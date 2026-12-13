//! Production single-process runner over [`SoftAarch64Engine`] and
//! [`carrick_kernel::dispatch::SyscallDispatcher`].
//!
//! Loads an AArch64 static or dynamic ELF into an [`AddressSpace`], brings up
//! [`SoftAarch64Vmm`] (`Aarch64EngineCore<SoftAarch64Vmm>`), binds the EL1
//! kernel and IPC descriptor-table windows for slot 0, and serves every
//! forwarded `HVC #2` syscall through production `SyscallDispatcher` and
//! `carrick-personality-linux` without fixture syscall replies.

use std::borrow::Cow;
use std::mem::offset_of;
use std::num::NonZeroU64;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use carrick_aarch64::{Aarch64Vcpu as _, Aarch64Vmm as _};
use carrick_el1_abi::{
    Counters, CurrentTask, EL1_COUNTERS_BASE, EL1_CURRENT_TASKS_OFFSET, EL1_MM_PORTAL_OFFSET,
    El1TaskId, IpcWindow, MmPortalSlots, SignalFrameCustody, SlotId, SnapshotGeneration,
    clear_current_task_record, get_el1_region_host_ptr, ipc_table_map_host,
    record_el1_region_host_ptr, record_ipc_window_host,
};
use carrick_guest_arch::ContextGeneration;
use carrick_guest_mem::GuestMemory;
use carrick_hal::{InGuestFlag, SyscallTrap, ThreadedEngine, TrapError, VcpuRegistry};
use carrick_kernel::compat::CompatReporter;
use carrick_kernel::dispatch::carrier_lifecycle::CarrierLifecycleMappings;
use carrick_kernel::dispatch::carrier_loop::{
    PendingNativeFault, SingleCarrierHandbackWait, StoppedSlotBackend, StoppedSlotLoad,
    StoppedSlotRefusal, SynchronousFaultDelivery, ZoneExitSettlement, ZoneSlotDriver,
    classify_synchronous_fault, deliver_synchronous_fault_to_owner,
    enter_mm_executor_then_register, install_host_alias_with_inventory,
    publish_leased_first_address_space, publish_stopped_zone_slot,
    resolve_host_first_touch_with_owner_wait, run_guest, settle_pending_native_synchronous_fault,
    settle_zone_exit, take_settled_native_fault_verdict,
};
use carrick_kernel::dispatch::mem::el1_reservations::CarrierReservations;
use carrick_kernel::dispatch::{
    CarrierBridges, DispatchOutcome, MmExecutorParticipation, SyscallDispatcher, SyscallRequest,
    boot_private_file_backings,
};
use carrick_kernel::el1_delegation::{
    clear_el1_region_host_ptr, get_orig_arg0, publish_current_task, recall_all_delegated,
    revalidate_current_task, settle_el1_boundary_for, settle_pending_host_work_for,
};
use carrick_kernel::el1_zone::{
    GuestSchedulerScope, SlotKickerRegistration, register_handback_publisher, register_slot_kicker,
};
use carrick_kernel::kernel::continuation::ipc::{host_window_backing, publish_file_table};
use carrick_kernel::kernel::exec_transaction::{
    core_file_mappings_from_address_space, proc_maps_from_address_space,
};
use carrick_kernel::kernel::identity_page::stamp_identity_page;
use carrick_kernel::kernel::{
    FrameInventorySnapshot, Kernel, VmaSummary, execution_slot_for_current_thread,
    is_default_ignore_signal, is_default_stop_signal, publish_idle_root,
};
use carrick_mem::linux_abi::{
    LINUX_AT_HWCAP2, LINUX_AT_NULL, LinuxAarch64Hwcap, syscall::lookup_aarch64,
};
use carrick_mem::memory::{AddressSpace, El1IrqMode, LINUX_EL1_KERNEL_BASE, LINUX_EL1_KERNEL_SIZE};
use carrick_softcpu_aarch64::GUEST_CPU_PROFILE;
use carrick_softcpu_aarch64::dispatch::SpawnExecutor;
use carrick_vfs::rootfs::RootFs;

use crate::HostBlockRunner;
use crate::facade::{GUEST_PAGE_BYTES, SoftAarch64Engine, SoftAarch64Vmm, SoftRetainedMetadata};

/// Host signal glue for the soft AArch64 runner: binds `carrick-signal-linux`
/// pending sets and pump wakeups without installing a host kick signal handler
/// (the soft runner kicks via `SoftKickHandle`).
pub struct SoftSignalGlue;

impl carrick_signal_linux::HostSignalGlue for SoftSignalGlue {
    fn kick_signal() -> i32 {
        #[cfg(target_os = "linux")]
        {
            libc::SIGRTMIN()
        }
        #[cfg(not(target_os = "linux"))]
        {
            30
        }
    }

    fn host_to_linux(host_signum: i32) -> i32 {
        host_signum
    }

    fn linux_to_host(linux_signum: i32) -> i32 {
        linux_signum
    }

    fn is_claimed(linux_signum: i32) -> bool {
        matches!(
            linux_signum,
            carrick_abi::LINUX_SIGHUP
                | carrick_abi::LINUX_SIGINT
                | carrick_abi::LINUX_SIGQUIT
                | carrick_abi::LINUX_SIGTERM
                | carrick_abi::LINUX_SIGCHLD
                | carrick_abi::LINUX_SIGPIPE
        ) || linux_signum == Self::kick_signal()
            || linux_signum == Self::nudge_signum()
    }

    fn poke() {
        #[cfg(not(target_os = "macos"))]
        carrick_hal::signal_pump::poke();
    }

    fn install_kick_handler() {}
}

/// The soft carrier's dispatcher bridges: the soft signal glue, and the
/// timer bridge every product carrier hands its dispatchers
/// ([`carrick_hal::KickerGuestTimers`], as `carrick_runtime::platform_bridges`
/// does), so an interval or POSIX timer arms and fires on soft A64 as it
/// does on KVM and soft x86 (#3631 L2b-2).
pub(crate) fn soft_bridges() -> CarrierBridges {
    CarrierBridges {
        host_signal: Arc::new(carrick_hal::host_signal_bridge::GenericHostSignalBridge::<
            SoftSignalGlue,
        >::new()),
        timers: Arc::new(carrick_hal::KickerGuestTimers::default()),
    }
}

/// Parameters for launching one single-process AArch64 guest through the
/// production kernel dispatcher.
pub struct SoftSingleProcessConfig<'a> {
    pub elf_bytes: &'a [u8],
    pub executable_path: &'a str,
    pub argv: Vec<Vec<u8>>,
    pub envp: Vec<Vec<u8>>,
    pub rootfs_dir: Option<&'a Path>,
    /// A writable host directory layered over `rootfs_dir` as the upper;
    /// `None` keeps the upper in memory.
    pub upper_dir: Option<&'a Path>,
    pub workdir: Option<&'a str>,
    pub el1_elf_override: Option<&'a [u8]>,
    pub max_syscalls: usize,
}

impl<'a> SoftSingleProcessConfig<'a> {
    #[must_use]
    pub fn new(elf_bytes: &'a [u8], executable_path: &'a str) -> Self {
        Self {
            elf_bytes,
            executable_path,
            argv: vec![executable_path.as_bytes().to_vec()],
            envp: Vec::new(),
            rootfs_dir: None,
            upper_dir: None,
            workdir: None,
            el1_elf_override: None,
            max_syscalls: 4096,
        }
    }

    fn stack_argv(&self) -> Cow<'_, [Vec<u8>]> {
        if self.argv.is_empty() {
            Cow::Owned(vec![self.executable_path.as_bytes().to_vec()])
        } else {
            Cow::Borrowed(&self.argv)
        }
    }
}

/// Per-reply census of forwarded `HVC #2` syscall completions, recorded at the
/// completion boundary by whichever production responder answered the mailbox.
/// The runner has no fixture responder: every reply is one of these sources.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Hvc2ReplyCensus {
    /// Served in ring by the EL1 image and completed at the boundary.
    pub ring_completed: u64,
    /// Answered by the production `SyscallDispatcher`.
    pub kernel_dispatched: u64,
    /// Refused by this runner with counted `ENOSYS`; also in `counted_enosys`.
    pub runner_refused: u64,
}

impl Hvc2ReplyCensus {
    /// Every reply the runner completed, whatever its source.
    #[must_use]
    pub const fn total(&self) -> u64 {
        self.ring_completed + self.kernel_dispatched + self.runner_refused
    }
}

/// Terminal synchronous EL0 fault lowered to Linux default signal death when
/// neither first-touch nor stale-stage-1 fault resolution applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SoftFaultTermination {
    pub signum: i32,
    pub si_code: i32,
    pub fault_addr: u64,
    pub elr: u64,
    pub syndrome: u64,
}

/// Namespace IDs attached to the launched soft root task.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SoftRootNamespaces {
    pub net: carrick_kernel::namespace::NsId,
    pub uts: carrick_kernel::namespace::NsId,
    pub pid: Option<carrick_kernel::namespace::NsId>,
}

/// Outcome and post-exit inspection handle for [`run_single_process`].
pub struct SoftProcessRun<X = HostBlockRunner>
where
    X: SpawnExecutor + Send + 'static,
    X::Error: core::fmt::Debug,
{
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub syscalls_dispatched: u64,
    pub reply_census: Hvc2ReplyCensus,
    pub terminating_fault: Option<SoftFaultTermination>,
    /// The authenticated owner whose settled terminal ended this run.
    pub terminal_owner: Option<SoftTerminalOwner>,
    /// `(aarch64_nr, syscall_name, count)` refused with `ENOSYS` in EL1 ring or host dispatch.
    pub counted_enosys: Vec<(u64, &'static str, u64)>,
    pub vmas: Vec<VmaSummary>,
    pub frame_inventory: FrameInventorySnapshot,
    pub root_namespaces: SoftRootNamespaces,
    pub engine: SoftAarch64Engine<X>,
}

static SOFT_CARRIER_ACTIVE: AtomicBool = AtomicBool::new(false);

/// Returned when a second soft AArch64 single-process carrier attempts to run
/// concurrently in the same host process while the process-global EL1 aperture
/// and IPC window are already bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SoftCarrierActiveError;

impl core::fmt::Display for SoftCarrierActiveError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("a soft AArch64 single-process carrier is already active in this host process")
    }
}

impl std::error::Error for SoftCarrierActiveError {}

struct SoftCarrierLease;

impl SoftCarrierLease {
    fn try_acquire() -> Result<Self, SoftCarrierActiveError> {
        SOFT_CARRIER_ACTIVE
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| Self)
            .map_err(|_| SoftCarrierActiveError)
    }
}

impl Drop for SoftCarrierLease {
    fn drop(&mut self) {
        SOFT_CARRIER_ACTIVE.store(false, Ordering::Release);
    }
}

struct El1ApertureScope {
    el1_host_ptr: usize,
    /// The root's retained lifecycle mappings. They retire after slot 0's
    /// publication clears and before the aperture is unpublished.
    lifecycle: Option<CarrierLifecycleMappings<SoftRetainedMetadata>>,
    /// The carrier's in-guest zone. It closes first: the root's address
    /// space and slot leave the zone while the aperture is still published.
    zone: Option<SoftZone>,
    _lease: SoftCarrierLease,
}

impl Drop for El1ApertureScope {
    fn drop(&mut self) {
        drop(self.zone.take());
        if self.el1_host_ptr != 0 {
            if get_el1_region_host_ptr() == self.el1_host_ptr {
                recall_all_delegated();
                clear_current_task_record(0);
                record_ipc_window_host(None);
            }
            drop(self.lifecycle.take());
            // The ABI compare-clear only withdraws the pointer. The kernel
            // retirement also releases every open-lifetime key before a new
            // soft carrier can publish its own region. Otherwise a late
            // recall worker uses the successor's open-file table.
            if get_el1_region_host_ptr() == self.el1_host_ptr {
                clear_el1_region_host_ptr();
            }
        }
    }
}

/// The soft carrier's one execution slot: mailbox slot 0, its single vCPU.
const SOFT_ZONE_SLOT: SlotId = SlotId::new(0);
/// The zone driver identity of the soft carrier's only executor.
const SOFT_ZONE_DRIVER: ZoneSlotDriver = ZoneSlotDriver::new(NonZeroU64::MIN);
/// The root's process ASID (ASID 0 is the carrier maintenance root's).
const SOFT_ROOT_ASID: u16 = 1;

/// The soft carrier's in-guest zone for one run, set up the way an HVF
/// executor sets up its first load: the guest scheduler on, the slot kicker
/// registered, the root executor admitted and registered, its vCPU slot
/// occupied and published, and the root's address space BOUND for EL1 to
/// install itself. Everything is carrier-scoped and leaves with this value.
pub struct SoftZone {
    /// The root's address space, open for EL1. Dropped first: it waits for
    /// no vCPU to have the space installed, then retires its entry.
    publication: Option<carrick_kernel::kernel::AddressSpacePublication>,
    participation: Option<MmExecutorParticipation>,
    registry: Arc<dyn VcpuRegistry>,
    tid: carrick_hal::ThreadId,
    mm: carrick_kernel::kernel::MmId,
    /// The root address space's `TTBR0_EL1` (stage-1 root GPA + `SOFT_ROOT_ASID`),
    /// retained so host first-touch fault supply can edit the root page tables
    /// even when EL1 left the idle vCPU on the maintenance root.
    lease_ttbr0: u64,
    in_guest: InGuestFlag,
    /// The zone was closed: its slot left, its space retired.
    closed: bool,
    _kicker: SlotKickerRegistration,
    _scheduler: GuestSchedulerScope,
}

/// Whose exit a settled soft vCPU exit is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SoftZoneExit {
    /// The loaded thread's own: a syscall, fault or kick of its thread.
    Root,
    /// EL1's idle exit, with the loaded thread parked in the zone on its
    /// record `own`: the exit carries no call of the thread's.
    Parked { own: carrick_el1_abi::RecordId },
    /// EL1 requeued the loaded thread on `own` (e.g. a host-work doorbell or
    /// preemption interrupted it before or during a call).
    Requeued { own: carrick_el1_abi::RecordId },
    /// EL1 switched another thread `current` onto slot 0 while the loaded
    /// thread parked on `own`, and `current` exited to the host.
    Switched {
        current: carrick_el1_abi::RecordId,
        own: Option<carrick_el1_abi::RecordId>,
    },
}

/// The soft mechanics of the stopped-slot publication: its vCPU's own SGI
/// target (affinity 0) and the one executor's driver role.
struct SoftStoppedSlot;

impl StoppedSlotBackend for SoftStoppedSlot {
    type Error = String;

    fn reschedule_target(&mut self) -> Result<u64, String> {
        Ok(carrick_guest_arch::sgi_target_of(0))
    }

    /// The soft carrier's one executor drives only slot 0: there is no
    /// slot it drove before to leave.
    fn prepare_driver(&mut self, _slot: SlotId, _driver: ZoneSlotDriver) -> Result<(), String> {
        Ok(())
    }
}

impl SoftZone {
    /// The EL1 zone slot this zone's one vCPU leases: the slot whose guest
    /// scheduler holds the root's records while the zone schedules it.
    pub const fn slot(&self) -> SlotId {
        SOFT_ZONE_SLOT
    }

    /// The root process's `TTBR0_EL1` value (stage-1 base GPA + `SOFT_ROOT_ASID`).
    pub const fn root_ttbr0(&self) -> u64 {
        self.lease_ttbr0
    }

    /// Start the zone for the booted `root` on `engine`'s one slot.
    pub fn start<X>(
        engine: &mut SoftAarch64Engine<X>,
        dispatcher: &SyscallDispatcher,
        root: &carrick_kernel::kernel::KernelContext,
    ) -> Result<Self, String>
    where
        X: SpawnExecutor + Send + 'static,
        X::Error: core::fmt::Debug,
    {
        // The root runs under its own ASID, so EL1 can switch this vCPU
        // between the root's space and the maintenance root.
        engine
            .configure_process_asid(SOFT_ROOT_ASID)
            .map_err(|e| format!("configure the soft root's ASID: {e}"))?;
        let lease_ttbr0 = engine
            .vcpu()
            .get_sys_reg(carrick_hal::SysReg::Ttbr0)
            .map_err(|e| format!("read the soft root's TTBR0: {e}"))?;
        // The soft vCPU has a GIC CPU interface and an EL1 virtual timer,
        // the interrupts the in-guest scheduler needs.
        let scheduler = GuestSchedulerScope::enable(true);
        let kick = engine.kick_handle();
        let kicker = register_slot_kicker(Box::new(move |slot| {
            if slot == SOFT_ZONE_SLOT {
                carrick_hal::VcpuKick::kick(&kick);
            }
        }));
        let carrier_root = engine
            .vm()
            .carrier_maintenance_root()
            .map_err(|e| format!("soft carrier maintenance root: {e}"))?;
        publish_idle_root(carrier_root.raw());

        let registry = engine.vm().fresh_fork_kicker();
        let tid = root.thread().registry_id();
        let in_guest = InGuestFlag::for_guest_thread();
        let slot = execution_slot_for_current_thread(Some(SOFT_ZONE_SLOT.index()))
            .map_err(|e| format!("soft root execution slot: {e}"))?;
        let (mut participation, enrollment) = enter_mm_executor_then_register(
            dispatcher,
            Some(Arc::clone(root.thread())),
            Arc::clone(&registry),
            tid,
            slot,
            || {
                registry.subscribe_register(
                    tid,
                    Box::new(engine.kick_handle()),
                    &in_guest,
                    Arc::new(|| {}),
                )
            },
        )
        .map_err(|e| format!("admit the soft root executor: {e}"))?;
        let mm = root.shared().mm().id();
        let mut zone = Self {
            publication: None,
            participation: None,
            registry,
            tid,
            mm,
            lease_ttbr0,
            in_guest,
            closed: false,
            _kicker: kicker,
            _scheduler: scheduler,
        };
        // The soft carrier runs one thread: nothing can freeze its
        // registration.
        if !matches!(
            enrollment,
            carrick_hal::VcpuRegistrationEnrollment::Registered
        ) {
            return Err("the soft root's vCPU registration is frozen".to_owned());
        }
        participation
            .occupy_slot(slot)
            .map_err(|e| format!("occupy the soft root's slot: {e}"))?;
        publish_stopped_zone_slot(
            StoppedSlotLoad {
                slot: SOFT_ZONE_SLOT,
                driver: SOFT_ZONE_DRIVER,
                mm,
                serial: root.thread().key().serial,
                bound_cpu: None,
                affinity: root.thread().control_slot().affinity_source(),
            },
            &mut SoftStoppedSlot,
        )
        .map_err(|refusal| match refusal {
            StoppedSlotRefusal::Backend(error) => error,
            StoppedSlotRefusal::Held(held) => {
                format!("soft zone slot 0 still held threads at the root's load: {held}")
            }
        })?;
        zone.publication =
            publish_leased_first_address_space(dispatcher, &mut participation, engine, lease_ttbr0)
                .map_err(|e| format!("BIND the soft root's address space: {e}"))?;
        zone.participation = Some(participation);
        if zone.publication.is_none() {
            return Err("the soft root's address space was not BOUND".to_owned());
        }
        Ok(zone)
    }

    /// Run the root's vCPU in the zone: the slot is in the guest, and the
    /// root's executor registration reads in-guest, for exactly the run.
    pub fn run_guest<R>(
        &self,
        thread: &carrick_kernel::kernel::Thread,
        run: impl FnOnce() -> R,
    ) -> R {
        let zone = carrick_kernel::el1_zone::zone().map(|zone| (zone, SOFT_ZONE_SLOT));
        self.in_guest.enter_guest();
        let result = run_guest(Some(thread), zone, run);
        self.in_guest.leave_guest();
        result
    }

    /// Settle slot 0 at a vCPU exit, as an HVF executor does
    /// ([`settle_zone_exit`]).
    pub fn settle_exit(&self) -> Result<SoftZoneExit, String> {
        self.settle_exit_for_stop(false)
    }

    /// Settle slot 0 at a vCPU exit. When `native_root_exit` is true, EL1
    /// crossed `NativeRootExit` and abandoned its stack, so slot 0 may
    /// already have released its installed space to `0`.
    pub fn settle_exit_for_stop(&self, native_root_exit: bool) -> Result<SoftZoneExit, String> {
        let Some(zone) = carrick_kernel::el1_zone::zone() else {
            return Err("the soft carrier's zone turned off under its run".to_owned());
        };
        let installed = zone.installed_space(SOFT_ZONE_SLOT);
        let (exit, space_ok) = match settle_zone_exit(zone, SOFT_ZONE_SLOT) {
            ZoneExitSettlement::Released
            | ZoneExitSettlement::Held {
                current: None,
                own: None,
            } => (
                SoftZoneExit::Root,
                installed == self.mm.raw() || (native_root_exit && installed == 0),
            ),
            ZoneExitSettlement::Held {
                current: None,
                own: Some(own),
            } => (SoftZoneExit::Parked { own }, installed == 0),
            ZoneExitSettlement::Requeued { own } => (
                SoftZoneExit::Requeued { own },
                installed == 0 || installed == self.mm.raw(),
            ),
            ZoneExitSettlement::Held {
                current: Some(current),
                own,
            } => (
                SoftZoneExit::Switched { current, own },
                installed == self.mm.raw() || (native_root_exit && installed == 0),
            ),
        };
        if !space_ok {
            return Err(format!(
                "soft zone slot 0 exited ({exit:?}) with unexpected space {installed:#x} (mm {:#x})",
                self.mm.raw()
            ));
        }
        Ok(exit)
    }

    /// Serve an idle exit EL1 took with the root parked in the zone: settle
    /// the host work it left for, then return the vCPU to the idle entry.
    /// EL1 keeps the root's wait (and its deadline on this slot's timer) and
    /// runs the root again when the wait ends; the root's next exit is an
    /// ordinary one.
    pub fn serve_idle_exit<X>(
        &self,
        engine: &mut SoftAarch64Engine<X>,
        dispatcher: &SyscallDispatcher,
    ) -> Result<(), String>
    where
        X: SpawnExecutor + Send + 'static,
        X::Error: core::fmt::Debug,
    {
        self.settle_idle_host_work(dispatcher);
        let frame = carrick_el1_abi::prepare_idle_frame(SOFT_ZONE_SLOT.index())
            .ok_or("the soft idle entry has no EL1 region")?;
        engine
            .enter_idle_entry(frame)
            .map_err(|e| format!("return the soft vCPU to the idle entry: {e}"))
    }

    /// Settle the host work EL1 left its idle loop for on the zone's slot.
    pub fn settle_idle_host_work(&self, dispatcher: &SyscallDispatcher) {
        settle_pending_host_work_for(SOFT_ZONE_SLOT.index(), dispatcher);
    }

    /// Wait in EL1's idle loop on the zone's slot while the executor holds
    /// no task: the pool's idle peer, as an HVF executor waits in the guest.
    /// A wake of a thread the guest schedules is a service record in EL1's
    /// run queue, never a host queue row; only a vCPU in the idle loop sees
    /// it (EL1 leaves the loop for the host) and only the slot's kick
    /// reaches it. The slot keeps its task record (the soft carrier runs
    /// one root, which the next load restores in full); only the frame is
    /// the idle entry's. `run` enters the vCPU through the executor's armed
    /// kick.
    pub fn run_idle<X, R>(
        &self,
        engine: &mut SoftAarch64Engine<X>,
        run: impl FnOnce(&mut SoftAarch64Engine<X>) -> R,
    ) -> Result<R, String>
    where
        X: SpawnExecutor + Send + 'static,
        X::Error: core::fmt::Debug,
    {
        let Some(zone) = carrick_kernel::el1_zone::zone() else {
            return Err("the soft carrier's zone turned off under its idle wait".to_owned());
        };
        Self::publish_idle_slot(zone);
        let frame = carrick_el1_abi::prepare_idle_frame(SOFT_ZONE_SLOT.index())
            .ok_or("the soft idle entry has no EL1 region")?;
        engine
            .enter_idle_entry(frame)
            .map_err(|e| format!("enter the soft vCPU's idle entry: {e}"))?;
        self.in_guest.enter_guest();
        let result = run_guest(None, Some((zone, SOFT_ZONE_SLOT)), || run(engine));
        self.in_guest.leave_guest();
        Ok(result)
    }

    /// Settle slot 0 after an idle wait ([`Self::run_idle`]): returns `Ok(None)`
    /// when the slot stayed idle with no space installed, or `Ok(Some(switched))`
    /// when EL1 switched a runnable thread onto the idle slot and that thread
    /// exited to the host (the caller hands it back via shared
    /// `zone::handback_switched_current` for adoption).
    pub fn settle_idle_exit(&self) -> Result<Option<carrick_el1_abi::RecordId>, String> {
        let Some(zone) = carrick_kernel::el1_zone::zone() else {
            return Err("the soft carrier's zone turned off under its idle wait".to_owned());
        };
        let installed = zone.installed_space(SOFT_ZONE_SLOT);
        match settle_zone_exit(zone, SOFT_ZONE_SLOT) {
            ZoneExitSettlement::Released | ZoneExitSettlement::Held { current: None, .. }
                if installed == 0 =>
            {
                Ok(None)
            }
            ZoneExitSettlement::Held {
                current: Some(switched),
                own: None,
            } => Ok(Some(switched)),
            other => Err(format!(
                "the soft idle slot settled into {other:?} with space {installed:#x} installed"
            )),
        }
    }

    /// Settle the loaded `thread`, which EL1 parked on its record `own`,
    /// into a host zone wait: the record stops being slot 0's home, so the
    /// slot is free for another thread's load, and a deadline the slot's
    /// timer kept for the park is the host's to keep (`until` converts the
    /// virtual count to what is left of it). Returns the record, the park's
    /// sequence and its remaining time (`None`: untimed).
    pub fn settle_parked(
        &self,
        thread: &carrick_kernel::kernel::Thread,
        own: carrick_el1_abi::RecordId,
        until: impl FnOnce(u64) -> Option<std::time::Duration>,
    ) -> Result<(carrick_el1_abi::RecordRef, u32, Option<std::time::Duration>), String> {
        let Some(zone) = carrick_kernel::el1_zone::zone() else {
            return Err("the soft carrier's zone turned off under a parked thread".to_owned());
        };
        let affinity = thread.affinity().words()[0];
        let (seq, timeout) = match zone.unhome(SOFT_ZONE_SLOT, own, affinity) {
            Some((seq, deadline)) => (
                seq,
                Some(until(deadline).ok_or_else(|| {
                    format!(
                        "the parked thread's deadline {deadline:#x} is outside the soft counter"
                    )
                })?),
            ),
            None => (0, None),
        };
        Ok((zone.record_ref(own), seq, timeout))
    }

    /// Close the zone in order: the root's address space retires, its
    /// executor leaves its slot and registry, and slot 0 is left undriven.
    /// The root's executor participation in its address space, the one
    /// every dispatch on the root's slot goes through.
    pub fn participation_mut(&mut self) -> Option<&mut MmExecutorParticipation> {
        self.participation.as_mut()
    }

    /// Publish slot 0 as carrying no loaded host task (`mm = 0`), mirroring
    /// `HvpatchPersistentExecutor::wait_in_guest`: any queued host-owned record
    /// on slot 0 is then recognized as needing its executor (`needs_executor`)
    /// so `probe_zone_runnable` takes and adopts it instead of looping in EL1's
    /// idle entry.
    fn publish_idle_slot(zone: &carrick_el1_abi::ZoneTables) {
        let passes = carrick_el1_abi::OwedPasses::new();
        zone.publish_slot(SOFT_ZONE_SLOT, 0, None, 0, &passes);
        passes.deliver(carrick_kernel::el1_zone::resched_slot);
        carrick_el1_abi::publish_zone_identity(SOFT_ZONE_SLOT.index(), 0, 0);
    }

    /// The shared carrier unloaded the stopped task from this seat. Keep its
    /// MM admission, release slot 0's occupancy, and publish `mm = 0` so
    /// queued host-owned siblings are adopted before the idle peer enters.
    pub fn vacate_task_slot(&mut self) {
        if let Some(participation) = self.participation.as_mut() {
            participation.vacate_slot();
        }
        if let Some(zone) = carrick_kernel::el1_zone::zone() {
            Self::publish_idle_slot(zone);
        }
    }

    /// The shared carrier is loading the task after the idle peer vacated its
    /// slot. Re-occupy and republish the stopped root before guest entry.
    pub fn occupy_task_slot(
        &mut self,
        root: &carrick_kernel::kernel::Thread,
    ) -> Result<(), String> {
        let slot = execution_slot_for_current_thread(Some(SOFT_ZONE_SLOT.index()))
            .map_err(|error| format!("soft root reload slot: {error}"))?;
        let participation = self
            .participation
            .as_mut()
            .ok_or("the soft zone lost its MM executor participation")?;
        participation
            .occupy_slot(slot)
            .map_err(|error| format!("reoccupy the soft root's slot: {error}"))?;
        publish_stopped_zone_slot(
            StoppedSlotLoad {
                slot: SOFT_ZONE_SLOT,
                driver: SOFT_ZONE_DRIVER,
                mm: self.mm,
                serial: root.key().serial,
                bound_cpu: None,
                affinity: root.control_slot().affinity_source(),
            },
            &mut SoftStoppedSlot,
        )
        .map_err(|refusal| match refusal {
            StoppedSlotRefusal::Backend(error) => error,
            StoppedSlotRefusal::Held(held) => {
                format!("soft zone slot 0 still held threads at task reload: {held}")
            }
        })
    }

    pub fn close(&mut self) -> Result<(), String> {
        if self.closed {
            return Ok(());
        }
        self.closed = true;
        drop(self.publication.take());
        drop(self.participation.take());
        self.registry.unregister(self.tid);
        carrick_kernel::el1_zone::leave_slot(SOFT_ZONE_SLOT, SOFT_ZONE_DRIVER.raw(), None)
            .map_err(|refused| format!("soft zone slot 0 refused to leave: {refused}"))
    }
}

impl Drop for SoftZone {
    fn drop(&mut self) {
        // An unwinding or failed run: the refusal has no one to report to.
        let _ = self.close();
    }
}

/// Patch `AT_HWCAP2` in the initial stack region to match [`GUEST_CPU_PROFILE`]
/// (`AT_HWCAP` is masked up front via [`AddressSpace::without_auxv_hwcap`]),
/// returning the serialized auxv bytes.
fn patch_stack_auxv_hwcap2(image: &mut AddressSpace) -> Result<Vec<u8>, String> {
    let Some(sp) = image.initial_stack_pointer() else {
        return Ok(image.linux_auxv_image().to_vec());
    };
    let stack_idx = image
        .regions()
        .iter()
        .position(|r| sp >= r.start && sp < r.end)
        .ok_or_else(|| format!("initial SP {sp:#x} outside AddressSpace regions"))?;
    let region_start = image.regions()[stack_idx].start;
    let bytes = image
        .region_bytes_mut(stack_idx)
        .ok_or_else(|| "missing stack region bytes".to_owned())?;

    let sp_off =
        usize::try_from(sp - region_start).map_err(|_| "initial SP offset overflow".to_owned())?;
    let read_u64_at = |buf: &[u8], off: usize| -> Result<u64, String> {
        let slice = buf
            .get(off..off.saturating_add(8))
            .ok_or_else(|| format!("initial stack auxv truncated at offset {off:#x}"))?;
        let mut word = [0u8; 8];
        word.copy_from_slice(slice);
        Ok(u64::from_le_bytes(word))
    };

    let argc = usize::try_from(read_u64_at(bytes, sp_off)?)
        .map_err(|_| "initial stack argc overflow".to_owned())?;
    // Skip argc + argv[0..argc] + NULL.
    let mut cursor = sp_off
        .checked_add((1usize.saturating_add(argc).saturating_add(1)).saturating_mul(8))
        .ok_or_else(|| "initial stack argv cursor overflow".to_owned())?;
    // Skip envp until NULL.
    loop {
        let env_ptr = read_u64_at(bytes, cursor)?;
        cursor = cursor
            .checked_add(8)
            .ok_or_else(|| "initial stack envp cursor overflow".to_owned())?;
        if env_ptr == 0 {
            break;
        }
    }

    let auxv_start = cursor;
    let hwcap2 = GUEST_CPU_PROFILE.hwcap2().bits();
    loop {
        let tag = read_u64_at(bytes, cursor)?;
        let val_off = cursor
            .checked_add(8)
            .ok_or_else(|| "initial stack auxv val offset overflow".to_owned())?;
        if tag == LINUX_AT_HWCAP2 {
            bytes[val_off..val_off + 8].copy_from_slice(&hwcap2.to_le_bytes());
        }
        cursor = cursor
            .checked_add(16)
            .ok_or_else(|| "initial stack auxv cursor overflow".to_owned())?;
        if tag == LINUX_AT_NULL {
            break;
        }
    }
    Ok(bytes[auxv_start..cursor].to_vec())
}

/// One per-ordinal EL1 counter array at `offset` in [`Counters`].
fn sample_el1_counter_array<X>(engine: &SoftAarch64Engine<X>, offset: usize) -> Option<Vec<u64>>
where
    X: SpawnExecutor + Send + 'static,
    X::Error: core::fmt::Debug,
{
    use carrick_aarch64::Aarch64Vmm as _;

    let bytes = engine
        .backend()
        .read_gpa(EL1_COUNTERS_BASE + offset as u64, 512 * 8)
        .ok()?;
    Some(
        bytes
            .chunks_exact(8)
            .map(|word| {
                let mut raw = [0u8; 8];
                raw.copy_from_slice(word);
                u64::from_le_bytes(raw)
            })
            .collect(),
    )
}

/// The nonzero `(aarch64_nr, syscall_name, count)` entries of `counts`.
fn named_counts(counts: impl Iterator<Item = u64>) -> Vec<(u64, &'static str, u64)> {
    counts
        .enumerate()
        .filter(|&(_, count)| count != 0)
        .map(|(nr, count)| {
            let nr = nr as u64;
            (
                nr,
                lookup_aarch64(nr).map_or("unknown", |call| call.name),
                count,
            )
        })
        .collect()
}

/// Sample counted `ENOSYS` refusals from `EL1_COUNTERS_BASE` (`refused` + `venue_refused`).
pub fn sample_el1_counted_enosys<X>(engine: &SoftAarch64Engine<X>) -> Vec<(u64, &'static str, u64)>
where
    X: SpawnExecutor + Send + 'static,
    X::Error: core::fmt::Debug,
{
    let (Some(ring), Some(venue)) = (
        sample_el1_counter_array(engine, offset_of!(Counters, refused)),
        sample_el1_counter_array(engine, offset_of!(Counters, venue_refused)),
    ) else {
        return Vec::new();
    };
    named_counts(
        ring.into_iter()
            .zip(venue)
            .map(|(ring, venue)| ring.saturating_add(venue)),
    )
}

/// Sample the nonzero EL1 lifecycle decline and refusal counts
/// (`Counters::lifecycle_declines`), such as a thread clone refused for want
/// of an executor (#3352).
pub fn sample_el1_lifecycle_declines<X>(
    engine: &SoftAarch64Engine<X>,
) -> Vec<(carrick_el1_abi::LifecycleDecline, u64)>
where
    X: SpawnExecutor + Send + 'static,
    X::Error: core::fmt::Debug,
{
    use carrick_aarch64::Aarch64Vmm as _;
    use carrick_el1_abi::LifecycleDecline;

    let Ok(bytes) = engine.backend().read_gpa(
        EL1_COUNTERS_BASE + offset_of!(Counters, lifecycle_declines) as u64,
        LifecycleDecline::COUNT * 8,
    ) else {
        return Vec::new();
    };
    LifecycleDecline::ALL
        .into_iter()
        .zip(bytes.chunks_exact(8))
        .map(|(reason, word)| {
            let mut raw = [0u8; 8];
            raw.copy_from_slice(word);
            (reason, u64::from_le_bytes(raw))
        })
        .filter(|&(_, count)| count != 0)
        .collect()
}

/// The soft carrier's census of a stalled run, read from the host's mapping
/// of the EL1 region without stopping the vCPU: what slot 0 of the zone
/// holds, the zone's event counters, authenticated register snapshots of live
/// `Parked` (futex) and `Queued` records taken under their owning queue locks
/// (`ZoneTables::live_context_snapshot`), and EL1's served and forwarded
/// counts of the thread calls with its lifecycle declines. Records without an
/// owning queue lock (`Host`, `OnCpu`, object-wait `Parked`, `Free`, or busy /
/// changed records) report `None` rather than performing an unsynchronized
/// context read. The caller holds the carrier, so the region is mapped; with
/// no region recorded the census is empty.
pub fn soft_stall_census() -> String {
    use std::fmt::Write as _;
    use std::sync::atomic::Ordering::Relaxed;

    let mut census = String::new();
    if let Some(zone) = carrick_el1_abi::zone_tables() {
        let slot = zone.slot(SOFT_ZONE_SLOT);
        let _ = writeln!(
            census,
            "slot 0: current {:?}, host record {:?}, runnable head {:?}, queued {}, timer_cval {}, queued_since {}, installed space {:#x}, pending host work {}",
            slot.current(),
            slot.host_record(),
            zone.runnable_head(SOFT_ZONE_SLOT),
            slot.queued(),
            slot.timer_cval(),
            slot.queued_since(),
            zone.installed_space(SOFT_ZONE_SLOT),
            carrick_el1_abi::peek_pending_host_work(SOFT_ZONE_SLOT),
        );
        let passes = carrick_el1_abi::OwedPasses::new();
        let records: Vec<_> = (1u32..=8)
            .filter_map(carrick_el1_abi::RecordId::from_raw)
            .map(|id| {
                let reference = zone.record_ref(id);
                let rec = zone.record(id);
                if let Some(snap) = zone.live_context_snapshot(reference, &passes) {
                    (
                        id.raw(),
                        snap.claim,
                        snap.identity.tid,
                        snap.identity.serial,
                        rec.holds_custody(),
                        Some((
                            snap.registers.pc,
                            snap.registers.flags,
                            snap.registers.args[0],
                            snap.registers.number,
                            snap.registers.saved_syscall_pc,
                        )),
                    )
                } else {
                    let ident = rec.identity();
                    let claim = rec.claim();
                    (
                        id.raw(),
                        claim,
                        ident.tid,
                        ident.serial,
                        rec.holds_custody(),
                        None,
                    )
                }
            })
            .collect();
        passes.deliver(|slot| zone.owe_resched(slot));
        let _ = writeln!(
            census,
            "records 1..=8 (id, claim, tid, serial, custody, ctx): {records:?}"
        );
        let c = &zone.counters;
        let claims: Vec<u64> = c.host_claims.iter().map(|n| n.load(Relaxed)).collect();
        let _ = writeln!(
            census,
            "zone: el1_parks {} host_parks {} el1_switches {} el1_preemptions {} el1_wakes {} host_wakes {} host_claims {claims:?} \
             idle_entries {} wfi {} idle_exits {} service_exits {} host_service_placements {} \
             host_ready_placements {} service_adoptions {} exit_adoptions {} host_handbacks {} \
             lost_adoptions {} stale_services {} host_queue_claims {} host_executor_parks {} el1_timeouts {}",
            c.el1_parks.load(Relaxed),
            c.host_parks.load(Relaxed),
            c.el1_switches.load(Relaxed),
            c.el1_preemptions.load(Relaxed),
            c.el1_wakes.load(Relaxed),
            c.host_wakes.load(Relaxed),
            c.el1_idle_entries.load(Relaxed),
            c.el1_wfi_entries.load(Relaxed),
            c.el1_idle_exits.load(Relaxed),
            c.el1_service_exits.load(Relaxed),
            c.host_service_placements.load(Relaxed),
            c.host_ready_placements.load(Relaxed),
            c.service_adoptions.load(Relaxed),
            c.exit_adoptions.load(Relaxed),
            c.host_handbacks.load(Relaxed),
            c.lost_adoptions.load(Relaxed),
            c.stale_services.load(Relaxed),
            c.host_queue_claims.load(Relaxed),
            c.host_executor_parks.load(Relaxed),
            c.el1_timeouts.load(Relaxed),
        );
    }
    let region = carrick_el1_abi::get_el1_region_host_ptr();
    if region != 0 {
        // SAFETY: the region is mapped while its pointer is recorded and
        // the caller holds the carrier; the counters are atomics at their
        // fixed offset in it.
        let counters = unsafe {
            &*((region + carrick_el1_abi::EL1_COUNTERS_OFFSET as usize) as *const Counters)
        };
        let calls: Vec<(usize, u64, u64)> = (0..512)
            .map(|nr| {
                (
                    nr,
                    counters.served[nr].load(Relaxed),
                    counters.forwarded[nr].load(Relaxed),
                )
            })
            .filter(|&(nr, s, f)| {
                s != 0 || f != 0 || matches!(nr, 220 | 98 | 93 | 94 | 115 | 101 | 124)
            })
            .collect();
        let refused: Vec<(usize, u64, u64)> = (0..513)
            .map(|nr| {
                (
                    nr,
                    counters.refused[nr].load(Relaxed),
                    counters.venue_refused[nr].load(Relaxed),
                )
            })
            .filter(|&(_, r, v)| r != 0 || v != 0)
            .collect();
        let declines: Vec<u64> = counters
            .lifecycle_declines
            .iter()
            .map(|n| n.load(Relaxed))
            .collect();
        let irqs: Vec<(usize, u64)> = [
            carrick_el1_abi::GIC_RESCHED_INTID as usize,
            carrick_el1_abi::GIC_KICK_INTID as usize,
            carrick_el1_abi::GIC_VTIMER_INTID as usize,
        ]
        .into_iter()
        .map(|id| (id, counters.irq_taken[id].load(Relaxed)))
        .collect();
        let exits: Vec<(usize, u64)> = counters
            .exit_reasons
            .iter()
            .enumerate()
            .map(|(i, n)| (i, n.load(Relaxed)))
            .filter(|&(_, count)| count != 0)
            .collect();
        let _ = writeln!(
            census,
            "EL1 (nr, served, forwarded): {calls:?}; faults {}; refused {refused:?}; irqs {irqs:?}; exits {exits:?}; lifecycle declines {declines:?}",
            counters.fault_taken.load(Relaxed),
        );
    }
    census
}

/// Sample the syscalls the EL1 ring completed without leaving the guest
/// (`Counters::served`), per native ordinal.
pub fn sample_el1_served<X>(engine: &SoftAarch64Engine<X>) -> Vec<(u64, &'static str, u64)>
where
    X: SpawnExecutor + Send + 'static,
    X::Error: core::fmt::Debug,
{
    sample_el1_counter_array(engine, offset_of!(Counters, served))
        .map_or_else(Vec::new, |served| named_counts(served.into_iter()))
}

/// Sample the guest kernel's per-site process-entry census
/// (`Counters::process_entries`, indexed by [`carrick_el1_abi::ProcessEntrySite`]).
pub fn sample_el1_process_entries<X>(
    engine: &SoftAarch64Engine<X>,
) -> [u64; carrick_el1_abi::ProcessEntrySite::COUNT]
where
    X: SpawnExecutor + Send + 'static,
    X::Error: core::fmt::Debug,
{
    use carrick_aarch64::Aarch64Vmm as _;
    use carrick_el1_abi::ProcessEntrySite;

    let mut out = [0u64; ProcessEntrySite::COUNT];
    let Ok(bytes) = engine.backend().read_gpa(
        EL1_COUNTERS_BASE + offset_of!(Counters, process_entries) as u64,
        ProcessEntrySite::COUNT * 8,
    ) else {
        return out;
    };
    for (slot, word) in out.iter_mut().zip(bytes.chunks_exact(8)) {
        let mut raw = [0u8; 8];
        raw.copy_from_slice(word);
        *slot = u64::from_le_bytes(raw);
    }
    out
}

/// Syscalls the EL1 ring routed, summed over every native ordinal.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct El1RouteCensus {
    /// Completed at EL1 without leaving the guest (`Counters::served`).
    pub served: u64,
    /// Forwarded to the host through `HVC #2` (`Counters::forwarded`).
    pub forwarded: u64,
}

/// Sample the EL1 ring's served and forwarded totals from `EL1_COUNTERS_BASE`.
pub fn sample_el1_routes<X>(engine: &SoftAarch64Engine<X>) -> Option<El1RouteCensus>
where
    X: SpawnExecutor + Send + 'static,
    X::Error: core::fmt::Debug,
{
    let total = |offset: usize| {
        sample_el1_counter_array(engine, offset)
            .map(|counts| counts.into_iter().fold(0u64, u64::saturating_add))
    };
    Some(El1RouteCensus {
        served: total(offset_of!(Counters, served))?,
        forwarded: total(offset_of!(Counters, forwarded))?,
    })
}

/// What the host published for the root task on mailbox slot 0, read from
/// the carrier's EL1 region and, for the lifecycle records, through the
/// guest's own stage-2 view of the dynamic metadata aperture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SoftRootPublication {
    /// `CurrentTask[0]`'s loaded task (its kernel TID, 0: none).
    pub task_tid: u64,
    /// `CurrentTask[0]`'s MM key: the root's kernel `MmId` (0: none).
    pub mm_key: u64,
    /// `CurrentTask[0]`'s published lifecycle page (guest address, 0: none).
    pub lifecycle_page: u64,
    /// `CurrentTask[0]`'s published control slot (guest address, 0: none).
    pub control_slot: u64,
    /// Both records lie inside the EL1 dynamic metadata aperture.
    pub in_metadata_aperture: bool,
    /// The namespace TID the mapped control slot carries.
    pub control_visible_tid: Option<u32>,
    /// The mapped lifecycle page lets EL1 serve thread or sigmask calls.
    pub page_serves_ring: bool,
    /// The carrier the MM portal at `EL1_MM_PORTAL_BASE` is bound to.
    pub portal_carrier: Option<NonZeroU64>,
    /// The carrier's own identity, the one its stage-2 core was minted
    /// with. The portal must be bound to exactly this.
    pub carrier: NonZeroU64,
    /// The published owner-memory wait venue is this region's zone and portal.
    pub portal_is_owner_wait_venue: bool,
    /// The root MM's reservation root is admitted in this carrier's shared
    /// reservation table, read through its reservation provider's view.
    pub reservation_root_admitted: bool,
}

impl SoftRootPublication {
    /// Whether the root's lifecycle, control and MM portal are what the EL1
    /// ring reads on its first entry.
    #[must_use]
    pub fn ring_ready(&self) -> bool {
        self.in_metadata_aperture
            && self.control_visible_tid.is_some()
            && self.page_serves_ring
            && self.portal_carrier == Some(self.carrier)
            && self.portal_is_owner_wait_venue
    }
}

/// Sample [`SoftRootPublication`] from a brought-up soft carrier.
pub fn sample_root_publication<X>(
    engine: &SoftAarch64Engine<X>,
) -> Result<SoftRootPublication, String>
where
    X: SpawnExecutor + Send + 'static,
    X::Error: core::fmt::Debug,
{
    use carrick_el1_abi::{
        EL1_DYNAMIC_METADATA_BASE, EL1_DYNAMIC_METADATA_SIZE, EL1_REGION_BASE, EL1_REGION_SIZE,
        ThreadControlSlot, ThreadLifecyclePage,
    };
    use carrick_hal::GuestVmBackend as _;

    let backend = engine.backend();
    let region = backend
        .host_ptr(EL1_REGION_BASE, EL1_REGION_SIZE as usize)
        .ok_or_else(|| "soft carrier EL1 region is not mapped".to_owned())?;
    // SAFETY: the carrier maps the whole fixed EL1 region; `CurrentTask` and
    // `MmPortalSlots` are aligned ABI records inside it.
    let (task, portal) = unsafe {
        (
            &*region
                .add(EL1_CURRENT_TASKS_OFFSET as usize)
                .cast::<CurrentTask>(),
            &*region
                .add(EL1_MM_PORTAL_OFFSET as usize)
                .cast::<MmPortalSlots>(),
        )
    };
    let task_tid = task.execution.task.load(Ordering::Acquire);
    let mm_key = task.mm.key.load(Ordering::Acquire);
    let lifecycle_page = task.metadata.lifecycle_page.load(Ordering::Acquire);
    let control_slot = task.metadata.control_slot.load(Ordering::Acquire);
    let inside = |gpa: u64, len: usize| {
        gpa >= EL1_DYNAMIC_METADATA_BASE
            && gpa
                .checked_add(len as u64)
                .is_some_and(|end| end <= EL1_DYNAMIC_METADATA_BASE + EL1_DYNAMIC_METADATA_SIZE)
    };
    let page_len = size_of::<ThreadLifecyclePage>();
    let control_len = size_of::<ThreadControlSlot>();
    let in_metadata_aperture =
        inside(lifecycle_page, page_len) && inside(control_slot, control_len);
    let mapped = |gpa: u64, len: usize| {
        in_metadata_aperture
            .then(|| backend.host_ptr(gpa, len))
            .flatten()
    };
    // SAFETY: a mapped, aligned retained control slot.
    let control_visible_tid = mapped(control_slot, control_len)
        .and_then(|ptr| unsafe { &*ptr.cast::<ThreadControlSlot>() }.visible_tid());
    let page_serves_ring = mapped(lifecycle_page, page_len).is_some_and(|ptr| {
        // SAFETY: a mapped, aligned retained lifecycle page.
        let page = unsafe { &*ptr.cast::<ThreadLifecyclePage>() };
        page.serves_threads() || page.serves_sigmask()
    });
    let portal_is_owner_wait_venue = get_el1_region_host_ptr() == region as usize
        && carrick_kernel::dispatch::carrier_loop::OwnerWaitVenue::published().is_ok();
    let reservation_root_admitted = {
        use carrick_kernel::dispatch::mem::el1_reservations::HostReservationProvider as _;
        let provider = backend
            .retained_metadata()
            .ok()
            .map(CarrierReservations::new);
        let backing = provider
            .as_ref()
            .and_then(|provider| provider.address_space_backing());
        let space = backing.as_ref().and_then(|backing| backing.region());
        space.is_some_and(|space| {
            let index = space.zone.spaces.find(mm_key).map(|entry| entry.index());
            let mm = carrick_el1_abi::ReservationMm::new(mm_key);
            matches!((index, mm), (Some(index), Some(mm)) if space.reservations.admitted(index, mm))
        })
    };
    Ok(SoftRootPublication {
        task_tid,
        mm_key,
        lifecycle_page,
        control_slot,
        in_metadata_aperture,
        control_visible_tid,
        page_serves_ring,
        portal_carrier: portal.carrier(),
        carrier: backend.carrier().raw(),
        portal_is_owner_wait_venue,
        reservation_root_admitted,
    })
}

/// Run a single-process AArch64 Linux ELF to exit on the native arm64 [`HostBlockRunner`].
pub fn run_single_process(
    config: &SoftSingleProcessConfig<'_>,
) -> Result<SoftProcessRun<HostBlockRunner>, String> {
    let executor =
        HostBlockRunner::new().map_err(|e| format!("HostBlockRunner::new failed: {e:?}"))?;
    run_single_process_with_executor(config, executor)
}

/// Run a single-process AArch64 Linux ELF to exit over an arbitrary [`SpawnExecutor`].
pub fn run_single_process_with_executor<X>(
    config: &SoftSingleProcessConfig<'_>,
    executor: X,
) -> Result<SoftProcessRun<X>, String>
where
    X: SpawnExecutor + Send + 'static,
    X::Error: core::fmt::Debug,
{
    run_single_process_with_executor_and_setup(config, executor, |_| Ok(()))
}

/// Run a single-process AArch64 Linux ELF to exit over an arbitrary [`SpawnExecutor`],
/// running `setup` after stage-2 and EL1 aperture publication and before the first step.
pub fn run_single_process_with_executor_and_setup<X, F>(
    config: &SoftSingleProcessConfig<'_>,
    executor: X,
    setup: F,
) -> Result<SoftProcessRun<X>, String>
where
    X: SpawnExecutor + Send + 'static,
    X::Error: core::fmt::Debug,
    F: FnOnce(&mut SoftAarch64Engine<X>) -> Result<(), String>,
{
    run_single_process_inner(config, executor, setup, |_, _, publish| publish())
}

/// The runner boundary at which `publish_soft_host_signals` runs. Every call
/// to it goes through the signal-publish hook with its site, so a witness
/// can see which boundary carried a host signal and force the odd
/// `zone_record` window on whichever one does (#3380, #3728).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SoftSignalPublishSite {
    /// Before the root (re-)enters the guest at the top of a syscall turn.
    PreEntry,
    /// After EL1's idle exit with the root parked, before serving it.
    IdleExit,
    /// Completing a host-dispatched syscall for a native signal owner.
    SyscallCompletion,
}

/// Witness entry wrapping every `publish_soft_host_signals` boundary (pre-entry,
/// idle exit and syscall completion, named by [`SoftSignalPublishSite`]) so a
/// test can deterministically force the mid-`bind_zone_record` odd-seqlock
/// window without bypassing any production code path (#3380, #3728).
#[cfg(any(test, feature = "test-support"))]
pub fn run_single_process_with_executor_setup_and_signal_publish_hook<X, F, H>(
    config: &SoftSingleProcessConfig<'_>,
    executor: X,
    setup: F,
    signal_publish_hook: H,
) -> Result<SoftProcessRun<X>, String>
where
    X: SpawnExecutor + Send + 'static,
    X::Error: core::fmt::Debug,
    F: FnOnce(&mut SoftAarch64Engine<X>) -> Result<(), String>,
    H: FnMut(
        SoftSignalPublishSite,
        &carrick_kernel::kernel::KernelContext,
        &mut dyn FnMut() -> Result<(), String>,
    ) -> Result<(), String>,
{
    run_single_process_inner(config, executor, setup, signal_publish_hook)
}

/// Finish a loaded root image with the soft carrier's EL1 surfaces: the EL0
/// entry trampoline, the EL1 vectors, syscall mailbox and clock, the identity
/// page, the mailbox arena and the HVPatch stage-1 tables.
///
/// This is what seeds a soft root's first register file
/// ([`carrick_aarch64::staged_cpu::StagedCpu::initial_root`] reads VBAR_EL1,
/// MAIR_EL1 and SCTLR_EL1.M from it), so an engine brought up from its result
/// satisfies the destination invariant that every task load checks
/// (`restore_aarch64_task_state`). Every soft root goes through here: the
/// production single-process runner, and any seat that loads a task image.
pub fn finalize_soft_root_image(image: AddressSpace) -> Result<AddressSpace, String> {
    image
        .with_el0_trampoline()
        .and_then(|img| img.with_el1_vectors_mailbox_clock(true, true, El1IrqMode::Gic))
        .and_then(AddressSpace::with_identity_page)
        .and_then(AddressSpace::with_syscall_mailbox_arena)
        .and_then(AddressSpace::with_hvpatch_stage1_page_tables)
        .map_err(|e| format!("finalize soft AArch64 AddressSpace: {e}"))
}

/// The soft carrier's root, booted and not yet run: the one root boot every
/// soft A64 run takes (#3631 L2b-2), whether the legacy single-process loop
/// or the shared `CarrierExecutor` pool drives it. It holds the root's
/// engine, its dispatcher and context, and the carrier's custody: the
/// process-global EL1 aperture and IPC window, the root's lifecycle
/// mappings. The selected driver starts the in-guest zone after taking the
/// boot apart.
pub struct SoftRootBoot<X>
where
    X: SpawnExecutor + Send + 'static,
    X::Error: core::fmt::Debug,
{
    // Fields drop in order: the dispatcher leaves before the aperture, and
    // the engine, which maps the EL1 region the aperture's retirement
    // writes, leaves last.
    dispatcher: SyscallDispatcher,
    root: carrick_kernel::kernel::KernelContext,
    wake_slot: Arc<SingleCarrierHandbackWait>,
    scope: El1ApertureScope,
    engine: SoftAarch64Engine<X>,
}

/// One step of a soft root carrier's retirement, in the one order
/// [`SoftSeatCarrier`] takes them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SoftRetirementStep {
    /// The root's zone closed: its space retired and its slot left.
    Zone,
    /// The seat's reference to the root thread left.
    RootThread,
    /// The root's kernel context left.
    RootContext,
    /// The carrier's dispatcher handle left, and it was the last one: the
    /// dispatcher's file table withdrew its IPC binding here.
    Dispatcher,
    /// The carrier's dispatcher handle left while someone else still held
    /// the dispatcher: its IPC binding outlives the aperture. The carrier's
    /// driver broke its contract; a retirement reports it.
    DispatcherStillShared,
    /// The carrier's kernel handle left.
    Kernel,
    /// The EL1 aperture, the lifecycle mappings and the carrier lease
    /// retired.
    Aperture,
    /// The engine, which maps the EL1 region, was dropped by the carrier
    /// (a retired carrier hands its engine to the caller instead).
    Engine,
}

/// The retirement steps of this host process's booted carriers, as each
/// one happened. One booted carrier lives at a time (the carrier lease), so
/// the record since the last take is one carrier's. A bare engine has no
/// order to witness and records nothing.
#[cfg(any(test, feature = "test-support"))]
static RETIREMENT_TRACE: std::sync::Mutex<Vec<SoftRetirementStep>> =
    std::sync::Mutex::new(Vec::new());

/// Take the steps recorded since the last take.
#[cfg(any(test, feature = "test-support"))]
pub fn take_soft_retirement_trace() -> Vec<SoftRetirementStep> {
    std::mem::take(
        &mut *RETIREMENT_TRACE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    )
}

/// Drop `part`, if the carrier still holds it, as retirement step `step`
/// of a `booted` carrier.
fn retire_part<T>(booted: bool, step: SoftRetirementStep, part: Option<T>) {
    if let Some(part) = part {
        drop(part);
        #[cfg(any(test, feature = "test-support"))]
        if booted {
            RETIREMENT_TRACE
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(step);
        }
        #[cfg(not(any(test, feature = "test-support")))]
        let _ = (booted, step);
    }
}

/// The one owner of a soft carrier (#3631 L2b-2): its engine and, for a
/// booted root, the root's zone, thread, kernel context, dispatcher and the
/// carrier custody (the EL1 aperture, the lifecycle mappings, the carrier
/// lease). A shared-executor seat drives it and hands it back whole.
///
/// The teardown order is this type's, not its holder's. Its one release
/// path is the private `release`: `Drop` and [`Self::retire`] both take it.
/// Whoever lets go of a carrier, on whichever thread, by a return, a `?` or
/// an unwind, the zone and the kernel graph leave first, the aperture
/// retires next and the engine, which maps the EL1 region the others
/// write, leaves last. [`Self::retire`] is the only way to take the engine
/// out, and it runs the same release first.
///
/// The parts cannot be taken apart outside this crate:
///
/// ```compile_fail,E0451
/// use carrick_softcpu_aarch64_host::{HostBlockRunner, SoftSeatCarrier};
/// fn engine_first(carrier: SoftSeatCarrier<HostBlockRunner>) {
///     let SoftSeatCarrier { engine, .. } = carrier;
///     drop(engine);
/// }
/// ```
///
/// ```compile_fail,E0616
/// use carrick_softcpu_aarch64_host::{HostBlockRunner, SoftSeatCarrier};
/// fn zone_after_custody(carrier: &mut SoftSeatCarrier<HostBlockRunner>) {
///     let _ = carrier.zone.take();
/// }
/// ```
///
/// ```compile_fail,E0616
/// use carrick_softcpu_aarch64_host::{HostBlockRunner, SoftSeatCarrier};
/// fn custody_first(carrier: &mut SoftSeatCarrier<HostBlockRunner>) {
///     drop(carrier.custody.take());
/// }
/// ```
///
/// The seat's view lends the zone; it cannot move it out:
///
/// ```compile_fail,E0507
/// use carrick_softcpu_aarch64_host::{HostBlockRunner, SoftSeatCarrier, SoftZone};
/// fn steal(carrier: &mut SoftSeatCarrier<HostBlockRunner>) -> Option<SoftZone> {
///     carrier.seat()?.zone.map(|zone| *zone)
/// }
/// ```
pub struct SoftSeatCarrier<X>
where
    X: SpawnExecutor + Send + 'static,
    X::Error: core::fmt::Debug,
{
    // Declared in retirement order. `release` is what enforces it.
    zone: Option<SoftZone>,
    root: Option<Arc<carrick_kernel::kernel::Thread>>,
    context: Option<carrick_kernel::kernel::KernelContext>,
    dispatcher: Option<Arc<std::sync::Mutex<SyscallDispatcher>>>,
    kernel: Option<Arc<carrick_kernel::kernel::Kernel>>,
    custody: Option<SoftRootCustody>,
    /// `Some` until the carrier retires.
    engine: Option<SoftAarch64Engine<X>>,
    /// A booted root's carrier (it had a custody), not a bare engine.
    booted: bool,
}

/// What a seat borrows from its carrier to run, load and serve the root.
pub struct SoftSeatView<'a, X>
where
    X: SpawnExecutor + Send + 'static,
    X::Error: core::fmt::Debug,
{
    pub engine: &'a mut SoftAarch64Engine<X>,
    pub zone: Option<&'a mut SoftZone>,
    pub root: Option<&'a Arc<carrick_kernel::kernel::Thread>>,
    pub context: Option<&'a carrick_kernel::kernel::KernelContext>,
}

/// What a booted root's driver borrows from its carrier to assemble the
/// root's pool and to sample its summary.
pub struct SoftRootView<'a, X>
where
    X: SpawnExecutor + Send + 'static,
    X::Error: core::fmt::Debug,
{
    pub engine: &'a mut SoftAarch64Engine<X>,
    pub context: &'a carrick_kernel::kernel::KernelContext,
    pub dispatcher: &'a Arc<std::sync::Mutex<SyscallDispatcher>>,
    pub kernel: &'a Arc<carrick_kernel::kernel::Kernel>,
}

impl<X> SoftSeatCarrier<X>
where
    X: SpawnExecutor + Send + 'static,
    X::Error: core::fmt::Debug,
{
    /// A bare engine with no root, zone or custody.
    pub fn bare(engine: SoftAarch64Engine<X>) -> Self {
        Self {
            zone: None,
            root: None,
            context: None,
            dispatcher: None,
            kernel: None,
            custody: None,
            engine: Some(engine),
            booted: false,
        }
    }

    /// The carrier's engine (`None` only while it retires).
    pub fn engine(&self) -> Option<&SoftAarch64Engine<X>> {
        self.engine.as_ref()
    }

    /// Whether the root runs in a zone.
    #[must_use]
    pub fn has_zone(&self) -> bool {
        self.zone.is_some()
    }

    /// The EL1 zone slot the root's zone leases, if it runs in one.
    pub fn zone_slot(&self) -> Option<SlotId> {
        self.zone.as_ref().map(SoftZone::slot)
    }

    /// The seat's borrow (`None` only while the carrier retires).
    pub fn seat(&mut self) -> Option<SoftSeatView<'_, X>> {
        Some(SoftSeatView {
            engine: self.engine.as_mut()?,
            zone: self.zone.as_mut(),
            root: self.root.as_ref(),
            context: self.context.as_ref(),
        })
    }

    /// The booted root's kernel context (`None`: a bare engine).
    pub fn root_context(&self) -> Option<&carrick_kernel::kernel::KernelContext> {
        self.context.as_ref()
    }

    /// The booted root's borrow (`None`: a bare engine).
    pub fn root_view(&mut self) -> Option<SoftRootView<'_, X>> {
        Some(SoftRootView {
            engine: self.engine.as_mut()?,
            context: self.context.as_ref()?,
            dispatcher: self.dispatcher.as_ref()?,
            kernel: self.kernel.as_ref()?,
        })
    }

    /// Start the booted root's zone, when the carrier published an EL1
    /// aperture (then the root runs in a zone). A bare engine, a carrier
    /// without an aperture and a started zone are left as they are.
    pub fn start_zone(&mut self) -> Result<(), String> {
        let (Some(engine), Some(custody), Some(context), Some(dispatcher)) = (
            self.engine.as_mut(),
            self.custody.as_ref(),
            self.context.as_ref(),
            self.dispatcher.as_ref(),
        ) else {
            return Ok(());
        };
        if self.zone.is_some() || custody.scope.el1_host_ptr == 0 {
            return Ok(());
        }
        let dispatcher = dispatcher
            .lock()
            .map_err(|_| "soft A64 dispatcher poisoned".to_owned())?;
        self.zone = Some(SoftZone::start(engine, &dispatcher, context)?);
        Ok(())
    }

    /// Publish `thread` as the task loaded on slot 0: its `CurrentTask`
    /// identity, its thread serial on `current_task.mm.thread_generation`,
    /// its lifecycle page and control slot (plus any newly stocked birth
    /// controls) in the dynamic metadata aperture, its engine guest thread
    /// id, and the stopped-zone slot occupancy. Mirrors
    /// `HvpatchPersistentExecutor::load` so EL1 sees the loaded sibling's
    /// exact identity rather than the root's.
    pub fn publish_loaded_thread(
        &mut self,
        thread: &Arc<carrick_kernel::kernel::Thread>,
        generation: carrick_kernel::kernel::objects::ExecutionGeneration,
        asid_generation: u64,
        file_table_id: u64,
        visible_pid: u32,
        ptrace_traced: bool,
    ) -> Result<(), String> {
        let engine = self
            .engine
            .as_mut()
            .ok_or_else(|| "the soft A64 carrier has retired".to_owned())?;
        let control = thread.control_lease();
        let visible_tid = match control.visible_tid() {
            Some(tid) => tid,
            None => {
                let tid = carrick_kernel::namespace::pid::ns_visible_thread_tid(thread)
                    .ok_or_else(|| "loaded soft A64 thread has no namespace identity".to_owned())?;
                if !control.publish_visible_tid(tid) {
                    return Err("loaded soft A64 thread changed lifecycle identity".to_owned());
                }
                tid
            }
        };
        engine
            .set_guest_thread_id(((visible_pid as u64) << 32) | (visible_tid as u64))
            .map_err(|e| format!("stamp soft guest thread id: {e}"))?;
        if let Some(custody) = self.custody.as_ref()
            && custody.scope.el1_host_ptr != 0
        {
            let root_generation = ContextGeneration::new(
                NonZeroU64::new(asid_generation)
                    .ok_or_else(|| "loaded soft A64 task has zero root generation".to_owned())?,
            );
            publish_current_task(
                SOFT_ZONE_SLOT.index(),
                El1TaskId::from_linux_tid(thread.key().tid.raw()),
                SnapshotGeneration::from_raw(generation.raw()),
                file_table_id,
                visible_pid,
                ptrace_traced,
                root_generation,
            );
            // SAFETY: `el1_host_ptr` points to the live EL1 region owned by
            // `custody`, and slot 0's `CurrentTask` sits at this fixed offset.
            let current_task = unsafe {
                &*((custody.scope.el1_host_ptr + EL1_CURRENT_TASKS_OFFSET as usize)
                    as *const CurrentTask)
            };
            current_task
                .mm
                .thread_generation
                .store(thread.key().serial.raw(), Ordering::Release);
            if let Some(lifecycle) = custody.scope.lifecycle.as_ref() {
                lifecycle
                    .publish(SOFT_ZONE_SLOT.index(), control)
                    .map_err(|error| format!("soft lifecycle publication failed: {error:?}"))?;
            }
        }
        if let Some(zone) = self.zone.as_mut() {
            zone.occupy_task_slot(thread)?;
        }
        Ok(())
    }

    /// Re-publish `thread`'s lifecycle mappings on slot 0 (mapping any newly
    /// stocked `birth_controls()` into the dynamic metadata aperture and
    /// binding their guest control addresses). Called right after serving
    /// `CarrierWork { ThreadStock }` while `thread` stays loaded.
    pub fn publish_thread_lifecycle(
        &self,
        thread: &carrick_kernel::kernel::Thread,
    ) -> Result<(), String> {
        if let Some(lifecycle) = self
            .custody
            .as_ref()
            .and_then(|custody| custody.scope.lifecycle.as_ref())
        {
            lifecycle
                .publish(SOFT_ZONE_SLOT.index(), thread.control_lease())
                .map_err(|error| format!("soft lifecycle publication failed: {error:?}"))?;
        }
        Ok(())
    }

    /// Take and claim any pending native-service notice posted by EL1 on
    /// stopped slot 0 (`CarrierWork`, `Entropy`), through the shared ARM
    /// [`carrick_aarch64::persistent::RetainedNativeService`].
    pub fn take_native_service(&self) -> Result<Option<SoftNativeService>, TrapError> {
        use carrick_hal::retained_metadata::RetainedMetadataMapper as _;
        if self.zone.is_none() {
            return Ok(None);
        }
        let Some(engine) = self.engine.as_ref() else {
            return Ok(None);
        };
        let metadata = engine.backend().retained_metadata()?;
        let guard = engine.backend().retained_metadata()?;
        let region = metadata.region().map_err(|error| {
            TrapError::Hypervisor(format!("soft native service region unavailable: {error:?}"))
        })?;
        let carrier = engine.backend().carrier().raw();
        // SAFETY: `region` points to this carrier's initialized EL1 region,
        // retained by `guard`, and slot 0's vCPU is stopped on the host.
        unsafe {
            carrick_aarch64::persistent::RetainedNativeService::take(
                region,
                guard,
                carrier,
                SOFT_ZONE_SLOT,
                carrick_kernel::el1_zone::complete_host_object_wake,
                |address, len, alignment| {
                    metadata
                        .pin_metadata_range(address, len, alignment)
                        .map_err(|error| {
                            TrapError::Hypervisor(format!(
                                "soft native service pin {address:#x}..+{len}: {error:?}"
                            ))
                        })
                },
            )
        }
    }

    /// Retire everything but the engine, in order: the zone closes (the
    /// root's space retires and its executor leaves slot 0) while the
    /// aperture is published; the root thread, its context, the dispatcher
    /// and the kernel leave (the file table withdraws its IPC binding from
    /// the mapped region); then the aperture, the lifecycle mappings and
    /// the carrier lease retire. The engine still maps the EL1 region
    /// throughout.
    fn release(&mut self) -> Result<(), String> {
        // Stop the carrier's guest timers and join its one timer thread
        // (#3833) before the zone closes and the kernel graph retires.
        if let Some(kernel) = self.kernel.as_ref() {
            kernel.shutdown_timers();
        }
        let closed = self.zone.as_mut().map_or(Ok(()), SoftZone::close);
        retire_part(self.booted, SoftRetirementStep::Zone, self.zone.take());
        retire_part(
            self.booted,
            SoftRetirementStep::RootThread,
            self.root.take(),
        );
        retire_part(
            self.booted,
            SoftRetirementStep::RootContext,
            self.context.take(),
        );
        // Someone else still holding the dispatcher would withdraw its IPC
        // binding after the aperture left. Report it; the order of this
        // carrier's own handles holds regardless.
        let shared = self
            .dispatcher
            .as_ref()
            .is_some_and(|dispatcher| Arc::strong_count(dispatcher) != 1);
        let dispatcher_step = if shared {
            SoftRetirementStep::DispatcherStillShared
        } else {
            SoftRetirementStep::Dispatcher
        };
        retire_part(self.booted, dispatcher_step, self.dispatcher.take());
        retire_part(self.booted, SoftRetirementStep::Kernel, self.kernel.take());
        retire_part(
            self.booted,
            SoftRetirementStep::Aperture,
            self.custody.take(),
        );
        closed?;
        if shared {
            return Err("the soft A64 dispatcher outlived its carrier".to_owned());
        }
        Ok(())
    }

    /// Retire the carrier and hand back its engine: the one way an engine
    /// leaves its carrier, after the same release every drop takes. A
    /// refused zone close or a dispatcher still held elsewhere is reported
    /// after the whole order ran; the engine is then dropped last, here.
    pub fn retire(mut self) -> Result<SoftAarch64Engine<X>, String> {
        self.release()?;
        self.engine
            .take()
            .ok_or_else(|| "the soft A64 carrier had already retired".to_owned())
    }
}

impl<X> Drop for SoftSeatCarrier<X>
where
    X: SpawnExecutor + Send + 'static,
    X::Error: core::fmt::Debug,
{
    fn drop(&mut self) {
        // An unwinding or failed run: the refusal has no one to report to.
        let _ = self.release();
        retire_part(self.booted, SoftRetirementStep::Engine, self.engine.take());
    }
}

/// A native-service ticket taken from a stopped soft A64 carrier slot.
pub type SoftNativeService = carrick_aarch64::persistent::RetainedNativeService<
    crate::facade::SoftMetadataPin,
    SoftRetainedMetadata,
>;

/// What a soft run's exit services tallied, for its summary.
#[derive(Clone, Debug, Default)]
pub struct SoftRunTally {
    pub reply_census: Hvc2ReplyCensus,
    /// `(native nr, count)` the capability profile refused with ENOSYS.
    pub refused_by_runner: std::collections::BTreeMap<u64, u64>,
    /// The synchronous fault whose default action ended the run.
    pub terminating_fault: Option<SoftFaultTermination>,
    /// Set only after the idle root-exit crossing has settled successfully.
    pub terminal_owner: Option<SoftTerminalOwner>,
}

/// The authenticated terminal source observed by the soft AArch64 carrier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SoftTerminalOwner {
    /// A root exit crossed on the idle lane and settled through `IdleRootExit`.
    IdleRootExit,
}

impl SoftTerminalOwner {
    pub const fn name(self) -> &'static str {
        match self {
            Self::IdleRootExit => "idle_root_exit",
        }
    }
}

/// Who publishes the booted root's first image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SoftRootTaskState {
    /// The boot does: the single-process loop runs the root directly.
    PublishAtBoot,
    /// The root's pool scheduler does (`publish_initial_task_state_gated`),
    /// after the boot.
    PublishedByPool,
}

/// The booted carrier's custody: the aperture, the root's lifecycle
/// mappings and the carrier lease. Only [`SoftSeatCarrier`] holds one, and
/// retires it after the zone closed and the kernel graph left.
struct SoftRootCustody {
    _wake_slot: Arc<SingleCarrierHandbackWait>,
    scope: El1ApertureScope,
}

impl<X> SoftRootBoot<X>
where
    X: SpawnExecutor + Send + 'static,
    X::Error: core::fmt::Debug,
{
    /// The booted root's namespaces.
    pub fn root_namespaces(&self) -> SoftRootNamespaces {
        SoftRootNamespaces {
            net: self.root.task().net_ns().id(),
            uts: self.root.task().uts_ns().id(),
            pid: self.root.task().pid_ns_region().map(|r| r.ns_id()),
        }
    }

    /// Hand the root to its pool driver as the one owner of its teardown.
    pub fn into_carrier(self) -> SoftSeatCarrier<X> {
        debug_assert!(
            self.scope.zone.is_none(),
            "pool boot unexpectedly started its zone"
        );
        let Self {
            dispatcher,
            root,
            wake_slot,
            scope,
            engine,
        } = self;
        SoftSeatCarrier {
            zone: None,
            root: Some(Arc::clone(root.thread())),
            kernel: Some(Arc::clone(root.kernel())),
            context: Some(root),
            dispatcher: Some(Arc::new(std::sync::Mutex::new(dispatcher))),
            custody: Some(SoftRootCustody {
                _wake_slot: wake_slot,
                scope,
            }),
            engine: Some(engine),
            booted: true,
        }
    }
}

/// Boot one soft A64 root from `config` over `executor`: its PID namespace
/// and rootfs, the loaded ELF and initial stack, the engine, and the
/// carrier's EL1 publication (aperture, IPC window, current task, MM portal,
/// lifecycle, reservation provider and birth source). The root does not run.
pub fn boot_soft_root<X>(
    config: &SoftSingleProcessConfig<'_>,
    executor: X,
    task_state: SoftRootTaskState,
) -> Result<SoftRootBoot<X>, String>
where
    X: SpawnExecutor + Send + 'static,
    X::Error: core::fmt::Debug,
{
    // Acquire the process-global soft carrier lease BEFORE creating any
    // container or PID namespace, so a concurrent soft carrier is refused
    // immediately with `SoftCarrierActiveError`.
    let carrier_lease = SoftCarrierLease::try_acquire().map_err(|e| e.to_string())?;
    // The root boots in its own PID namespace, as a `carrick run` root does
    // by default (`PidMode::Private`), so it is PID 1 there (#3339).
    let container = Arc::new(carrick_kernel::kernel::Container::new(
        carrick_kernel::kernel::LaunchContext::unmanaged(carrick_kernel::kernel::RunId::new(
            "soft-single-process",
        )),
    ));
    container
        .install_private_pid_ns()
        .map_err(|e| format!("soft root PID namespace: {e}"))?;
    let mut dispatcher = SyscallDispatcher::with_bridges_in_container(soft_bridges(), container)
        .map_err(|e| format!("soft root bootstrap: {e}"))?;
    if let Some(root_dir) = config.rootfs_dir {
        let rootfs = RootFs::from_immutable_host_dir(root_dir).map_err(|e| {
            format!(
                "RootFs::from_immutable_host_dir({}): {e}",
                root_dir.display()
            )
        })?;
        dispatcher.set_rootfs_layer(rootfs);
    }
    if let Some(upper) = config.upper_dir {
        let host = carrick_vfs::fs_backend::HostFsBackend::from_path(upper)
            .map_err(|e| format!("HostFsBackend::from_path({}): {e}", upper.display()))?;
        dispatcher.set_fs_backend(Box::new(host));
    }
    if let Some(workdir) = config.workdir {
        dispatcher
            .try_set_cwd(workdir)
            .map_err(|e| format!("set initial workdir {workdir:?}: errno {}", e.get()))?;
    }
    let proc_argv = config
        .stack_argv()
        .iter()
        .map(|arg| String::from_utf8_lossy(arg).into_owned())
        .collect();
    dispatcher.set_executable_identity(config.executable_path, proc_argv, config.envp.clone());

    boot_soft_root_with_dispatcher_and_lease(
        dispatcher,
        carrier_lease,
        config,
        executor,
        task_state,
    )
    .map_err(|error| match error {
        carrick_kernel::run_result::RuntimeError::CarrierFailed(message) => message,
        other => other.to_string(),
    })
}

/// Boot one soft A64 root onto an already-prepared `SyscallDispatcher`
/// (`Runtime::prepare`'s OCI rootfs, bind mounts, credentials, seccomp,
/// stdio sink, container namespaces, and executable identity). The prepared
/// dispatcher supplies cwd and filesystem state. The config describes the
/// loaded image and stack. Preserves
/// [`carrick_mem::memory::AddressSpaceError`] on ELF/interpreter load failure
/// so `carrick run` classifies 126/127 identically to HVF and x86 CPL0
/// (#3953 L8a).
pub fn boot_soft_root_with_dispatcher<X>(
    dispatcher: SyscallDispatcher,
    config: &SoftSingleProcessConfig<'_>,
    executor: X,
    task_state: SoftRootTaskState,
) -> Result<SoftRootBoot<X>, carrick_kernel::run_result::RuntimeError>
where
    X: SpawnExecutor + Send + 'static,
    X::Error: core::fmt::Debug,
{
    let carrier_lease = SoftCarrierLease::try_acquire()
        .map_err(|e| carrick_kernel::run_result::RuntimeError::CarrierFailed(e.to_string()))?;
    boot_soft_root_with_dispatcher_and_lease(
        dispatcher,
        carrier_lease,
        config,
        executor,
        task_state,
    )
}

fn boot_soft_root_with_dispatcher_and_lease<X>(
    mut dispatcher: SyscallDispatcher,
    carrier_lease: SoftCarrierLease,
    config: &SoftSingleProcessConfig<'_>,
    executor: X,
    task_state: SoftRootTaskState,
) -> Result<SoftRootBoot<X>, carrick_kernel::run_result::RuntimeError>
where
    X: SpawnExecutor + Send + 'static,
    X::Error: core::fmt::Debug,
{
    use carrick_kernel::run_result::RuntimeError;
    let carrier_failed = |msg: String| RuntimeError::CarrierFailed(msg);

    let topology = carrick_hal::carrier::carrier_topology(&crate::facade::SoftArmCarrier);
    let cpu_count = usize::from(topology.cpu_count().get().get());

    let argv = config.stack_argv();

    let root_ctx = dispatcher
        .capture_one_task_context()
        .map_err(|e| carrier_failed(format!("capture root KernelContext: {e}")))?;
    let mut image = dispatcher
        .with_kernel_credentials(&root_ctx, || {
            AddressSpace::load_elf_bytes_with_reader(config.elf_bytes, &|interp_path| {
                dispatcher.read_exec_file(interp_path)
            })
        })?
        .with_vdso_auxv(false)
        .without_auxv_hwcap(LinuxAarch64Hwcap::all() - GUEST_CPU_PROFILE.hwcap())
        .with_main_file_path(config.executable_path)
        .with_linux_initial_stack_execfn_page_size(
            argv.iter(),
            &config.envp,
            config.executable_path.as_bytes(),
            GUEST_PAGE_BYTES,
        )?;

    let auxv_bytes = patch_stack_auxv_hwcap2(&mut image).map_err(carrier_failed)?;
    let image = finalize_soft_root_image(image).map_err(carrier_failed)?;

    // Bind the carrier kernel's shared per-process timer delivery to the soft
    // root's dispatcher, so POSIX and interval timers armed through it fire
    // from the carrier's one `TimerOwner` onto `root_ctx.task()` (#3833).
    dispatcher.bind_process_timer_delivery(&root_ctx);
    // Publish the soft carrier's CPU count on ITS kernel before the guest
    // runs, so the root's affinity, /proc/cpuinfo, /sys/devices/system/cpu and
    // EL1's ZoneTables::carrier_cpu_count() all agree on one topology truth
    // (#3627, #3657). The kernel owns it, so another carrier in this process
    // may publish a different count (#3635). The root was born before its
    // kernel had a count, so it takes the published one here.
    root_ctx.kernel().publish_guest_cpu_count(cpu_count);
    root_ctx
        .thread()
        .set_affinity(carrick_kernel::kernel::scheduler::CpuAffinity::all(
            root_ctx.kernel().guest_cpu_count(),
        ));
    dispatcher
        .publish_initial_image_state(
            proc_maps_from_address_space(&image),
            auxv_bytes,
            core_file_mappings_from_address_space(&image),
            boot_private_file_backings(&image),
        )
        .map_err(|e| carrier_failed(format!("publish initial image state: {e}")))?;

    let ipc = host_window_backing(&dispatcher);
    let mut engine = SoftAarch64Vmm::bring_up_with_executor_and_topology(
        &image,
        config.el1_elf_override,
        ipc.clone(),
        executor,
        &topology,
    )
    .map_err(|e| carrier_failed(format!("SoftAarch64Vmm bring-up: {e}")))?;
    engine
        .vm_mut()
        .set_frame_cow_authority(dispatcher.single_carrier_first_touch_authority());

    stamp_identity_page(&mut engine, &dispatcher, &root_ctx)
        .map_err(|e| carrier_failed(format!("stamp identity page: {e}")))?;
    // The engine names the root's own MM, as an HVF initial runner binds it
    // (`admit_bound_mm`), before its first load: the MM ids come from one
    // process-wide source, so a second soft run's root is not MM 1, and the
    // owner BIND and every owner transfer authenticate against this id.
    // The root's ASID is the fixed soft root ASID; its generation is the
    // MM's, as on HVF without a process context.
    let root_mm = root_ctx.shared().mm().id().raw();
    engine.bind_task_snapshot_identity(root_mm, root_mm);
    let visible_pid = carrick_kernel::namespace::pid::ns_visible_task_pid(root_ctx.task())
        .ok_or_else(|| carrier_failed("soft root task has no namespace identity".to_owned()))?;
    let visible_tid = carrick_kernel::namespace::pid::ns_visible_thread_tid(root_ctx.thread())
        .ok_or_else(|| carrier_failed("soft root thread has no namespace identity".to_owned()))?;
    engine
        .set_guest_thread_id(((visible_pid as u64) << 32) | (visible_tid as u64))
        .map_err(|e| carrier_failed(format!("stamp guest thread id: {e}")))?;

    let mut aperture_scope = El1ApertureScope {
        el1_host_ptr: 0,
        lifecycle: None,
        zone: None,
        _lease: carrier_lease,
    };
    if let Some(el1_host_ptr) = carrick_hal::GuestVmBackend::host_ptr(
        engine.backend(),
        LINUX_EL1_KERNEL_BASE,
        LINUX_EL1_KERNEL_SIZE as usize,
    ) {
        let ptr = el1_host_ptr as usize;
        // SAFETY: `el1_host_ptr` backs the full writable EL1 region for `aperture_scope`,
        // and no vCPU or host signal producer has accessed the ingress queue yet.
        unsafe {
            carrick_el1_abi::SharedSignalIngressQueue::initialize_at(
                (ptr + carrick_el1_abi::EL1_SIGNAL_INGRESS_OFFSET as usize)
                    as *mut carrick_el1_abi::SharedSignalIngressQueue,
            );
        }
        record_el1_region_host_ptr(ptr);
        aperture_scope.el1_host_ptr = ptr;
        if let Some(ipc_backing) = &ipc {
            // SAFETY: `engine` retains `ipc_backing` across the entire lifetime of `aperture_scope`.
            let window = unsafe {
                IpcWindow::new(
                    ipc_backing.directory_ptr() as usize,
                    ipc_backing.directory_len(),
                    ipc_backing.pool_ptr() as usize,
                    ipc_backing.pool_len(),
                )
            };
            record_ipc_window_host(window);
            if let Some(map) = ipc_table_map_host() {
                map.publish_window();
            }
        }
        let tid = root_ctx.thread().key().tid.raw();
        let file_table_id = root_ctx.resources().files().id().raw();
        let root_generation = if let Some(existing) =
            root_ctx.thread().execution_state().generation()
        {
            SnapshotGeneration::from_raw(existing.raw())
        } else if task_state == SoftRootTaskState::PublishedByPool {
            // The pool's scheduler publishes the root's first image, gated,
            // as every carrier pool does; a first image is always the
            // initial generation.
            SnapshotGeneration::from_raw(
                carrick_kernel::kernel::objects::ExecutionGeneration::INITIAL.raw(),
            )
        } else {
            let generation = root_ctx
                .thread()
                .publish_initial_task_state(carrick_kernel::kernel::objects::MigratableTaskState {
                    cpu: engine.snapshot_initial_task_state().map_err(|e| {
                        carrier_failed(format!("snapshot soft root CPU state: {e}"))
                    })?,
                    mm: root_ctx.shared().mm().id(),
                    asid_generation: root_mm,
                })
                .map_err(|e| {
                    carrier_failed(format!("publish soft root initial execution state: {e}"))
                })?;
            SnapshotGeneration::from_raw(generation.raw())
        };
        if let Some(one) = NonZeroU64::new(1) {
            publish_current_task(
                0,
                El1TaskId::from_linux_tid(tid),
                root_generation,
                file_table_id,
                visible_pid,
                false,
                ContextGeneration::new(one),
            );
        }
        // SAFETY: `el1_host_ptr` points to the live `LINUX_EL1_KERNEL_SIZE` stage-2 window,
        // and `EL1_CURRENT_TASKS_OFFSET` is aligned to `CurrentTask` inside that window.
        let current_task = unsafe {
            &*((el1_host_ptr as usize + EL1_CURRENT_TASKS_OFFSET as usize) as *const CurrentTask)
        };
        current_task.mm.key.store(
            root_ctx.shared().mm().id().raw(),
            std::sync::atomic::Ordering::Relaxed,
        );
        current_task.mm.thread_generation.store(
            root_ctx.thread().key().serial.raw(),
            std::sync::atomic::Ordering::Release,
        );
        {
            // SAFETY: `el1_host_ptr` points to the live `LINUX_EL1_KERNEL_SIZE`
            // stage-2 window, and `EL1_MM_PORTAL_OFFSET` is aligned inside it.
            let portal =
                unsafe { &*((ptr + EL1_MM_PORTAL_OFFSET as usize) as *const MmPortalSlots) };
            // Owner-memory waits authenticate against this binding: it is the
            // carrier's one identity, the one its stage-2 core was minted with.
            if !portal.bind_carrier(engine.backend().carrier().raw()) {
                return Err(carrier_failed(
                    "soft carrier MM portal is already bound".to_owned(),
                ));
            }
            // The soft engine has no owner-transfer custody, so the root's
            // MM opens on the legacy venue and only the owner could write a
            // signal frame there: EL1 accepts a caught handler only for an
            // owner-admitted MM (#2814 retires this).
            if !portal.publish_signal_frame_custody(SignalFrameCustody::AdmittedOwner) {
                return Err(carrier_failed(
                    "soft carrier signal-frame custody is already published".to_owned(),
                ));
            }
        }
        aperture_scope.lifecycle =
            Some(publish_root_lifecycle(&engine, &root_ctx).map_err(carrier_failed)?);
        // The first load's `Bind` admission imports the root's reservation
        // root through this carrier's provider, as an HVF binding installs
        // it: without one, EL1 never admits the root and refuses its BIND.
        dispatcher
            .install_reservation_provider(Arc::new(CarrierReservations::new(
                engine.backend().retained_metadata().map_err(|e| {
                    carrier_failed(format!("retain the soft carrier's EL1 region: {e:?}"))
                })?,
            )))
            .map_err(|e| {
                carrier_failed(format!(
                    "install the soft carrier's reservation provider: {e:?}"
                ))
            })?;
        // EL1 admits the root against the zone's own PID namespace and
        // issuers: hand the kernel's births to them before the first entry,
        // as the HVF and x86 carriers bind theirs.
        let births = engine
            .vm()
            .birth_serial_source()
            .map_err(|e| carrier_failed(format!("soft carrier birth source: {e}")))?;
        root_ctx
            .kernel()
            .bind_initial_birth_source(births)
            .map_err(|e| carrier_failed(format!("bind the soft carrier birth source: {e}")))?;
    }

    dispatcher
        .activate_file_authority(root_ctx.resources().files())
        .map_err(|e| carrier_failed(format!("activate file authority: {e:?}")))?;
    let wake_slot = Arc::new(SingleCarrierHandbackWait::for_current_thread());
    if aperture_scope.el1_host_ptr != 0 {
        register_handback_publisher(wake_slot.publisher());
        publish_file_table(&root_ctx);
    }

    Ok(SoftRootBoot {
        engine,
        dispatcher,
        root: root_ctx,
        wake_slot,
        scope: aperture_scope,
    })
}

fn run_single_process_inner<X, F, H>(
    config: &SoftSingleProcessConfig<'_>,
    executor: X,
    setup: F,
    signal_publish_hook: H,
) -> Result<SoftProcessRun<X>, String>
where
    X: SpawnExecutor + Send + 'static,
    X::Error: core::fmt::Debug,
    F: FnOnce(&mut SoftAarch64Engine<X>) -> Result<(), String>,
    H: FnMut(
        SoftSignalPublishSite,
        &carrick_kernel::kernel::KernelContext,
        &mut dyn FnMut() -> Result<(), String>,
    ) -> Result<(), String>,
{
    let SoftRootBoot {
        mut engine,
        dispatcher,
        root: root_ctx,
        wake_slot,
        scope: mut aperture_scope,
    } = boot_soft_root(config, executor, SoftRootTaskState::PublishAtBoot)?;
    // The dispatcher (and the kernel graph it holds) leaves before the
    // aperture: its file table withdraws its IPC binding from the mapped
    // region, on every path.
    let outcome = {
        let mut dispatcher = dispatcher;
        let zone = if aperture_scope.el1_host_ptr != 0 {
            SoftZone::start(&mut engine, &dispatcher, &root_ctx)
                .map(|zone| aperture_scope.zone = Some(zone))
        } else {
            Ok(())
        };
        let root_namespaces = SoftRootNamespaces {
            net: root_ctx.task().net_ns().id(),
            uts: root_ctx.task().uts_ns().id(),
            pid: root_ctx.task().pid_ns_region().map(|r| r.ns_id()),
        };
        drop(root_ctx);
        let _host_signals = SoftHostSignalScope::bind(&engine);
        let run = zone.and_then(|()| setup(&mut engine)).and_then(|()| {
            drive_single_process_syscalls(
                &mut engine,
                &mut dispatcher,
                &wake_slot,
                aperture_scope.zone.as_mut(),
                config.max_syscalls,
                signal_publish_hook,
            )
        });
        // The root's executor leaves its slot, and its space retires, before
        // the kernel graph does.
        let closed = aperture_scope
            .zone
            .take()
            .map_or(Ok(()), |mut zone| zone.close());
        run.and_then(|summary| closed.map(|()| (summary, root_namespaces)))
    };
    drop(aperture_scope);
    let (summary, root_namespaces) = outcome?;
    Ok(SoftProcessRun {
        exit_code: summary.exit_code,
        stdout: summary.stdout,
        stderr: summary.stderr,
        syscalls_dispatched: summary.syscalls_dispatched,
        reply_census: summary.reply_census,
        terminating_fault: summary.terminating_fault,
        terminal_owner: None,
        counted_enosys: summary.counted_enosys,
        vmas: summary.vmas,
        frame_inventory: summary.frame_inventory,
        root_namespaces,
        engine,
    })
}

/// The host-signal scope of one soft run: the process's pending host
/// signal sets start and end empty, and the signal pump wakes the run by
/// kicking the root's vCPU. Every soft run driver holds one for the run.
pub struct SoftHostSignalScope {
    #[cfg(not(target_os = "macos"))]
    pump_wake: Option<carrick_hal::signal_pump::PumpWakeBinding>,
}

impl SoftHostSignalScope {
    /// Bind the scope to `engine`'s vCPU kick.
    pub fn bind<X>(engine: &SoftAarch64Engine<X>) -> Self
    where
        X: SpawnExecutor + Send + 'static,
        X::Error: core::fmt::Debug,
    {
        #[cfg(not(target_os = "macos"))]
        {
            carrick_signal_linux::clear_proc_pending();
            carrick_signal_linux::clear_thread_pending();
            let pump_kick = engine.kick_handle();
            Self {
                pump_wake: Some(carrick_hal::signal_pump::bind_pump_wake::<SoftSignalGlue>(
                    Arc::new(move || {
                        carrick_hal::VcpuKick::kick(&pump_kick);
                    }),
                )),
            }
        }
        #[cfg(target_os = "macos")]
        {
            let _ = engine;
            Self {}
        }
    }
}

impl Drop for SoftHostSignalScope {
    fn drop(&mut self) {
        // The pump stops kicking this run before its pending sets clear.
        #[cfg(not(target_os = "macos"))]
        {
            drop(self.pump_wake.take());
            carrick_signal_linux::clear_proc_pending();
            carrick_signal_linux::clear_thread_pending();
        }
    }
}

/// Publish the root thread's lifecycle page and control slot on mailbox slot
/// 0 through the shared carrier lifecycle publisher, mapping each retained
/// slab into this carrier's EL1 dynamic metadata aperture, exactly as an HVF
/// executor does when it loads a task.
fn publish_root_lifecycle<X>(
    engine: &SoftAarch64Engine<X>,
    root: &carrick_kernel::kernel::KernelContext,
) -> Result<CarrierLifecycleMappings<SoftRetainedMetadata>, String>
where
    X: SpawnExecutor + Send + 'static,
    X::Error: core::fmt::Debug,
{
    // The single-process facade has no sibling vCPU (#1236 M2): a thread
    // clone is a counted EAGAIN in ring, never a thread that never runs (#3352).
    let mappings = CarrierLifecycleMappings::new(
        engine
            .backend()
            .retained_metadata()
            .map_err(|e| format!("retain the soft carrier's EL1 region: {e:?}"))?,
    );
    let control = root.thread().control_lease();
    if control.visible_tid().is_none() {
        let tid = carrick_kernel::namespace::pid::ns_visible_thread_tid(root.thread())
            .ok_or_else(|| "soft root thread has no namespace identity".to_owned())?;
        if !control.publish_visible_tid(tid) {
            return Err("soft root thread changed lifecycle identity".to_owned());
        }
    }
    mappings
        .publish(0, control)
        .map_err(|error| format!("soft root lifecycle publication failed: {error:?}"))?;
    Ok(mappings)
}

/// Drive an already-brought-up [`SoftAarch64Engine`] against `dispatcher` until
/// guest exit (`exit` / `exit_group`) or error.
pub fn drive_single_process_engine<X>(
    mut engine: SoftAarch64Engine<X>,
    dispatcher: &mut SyscallDispatcher,
    max_syscalls: usize,
) -> Result<SoftProcessRun<X>, String>
where
    X: SpawnExecutor + Send + 'static,
    X::Error: core::fmt::Debug,
{
    let _carrier_lease = SoftCarrierLease::try_acquire().map_err(|e| e.to_string())?;
    let wake_slot = Arc::new(SingleCarrierHandbackWait::for_current_thread());
    if get_el1_region_host_ptr() != 0 {
        register_handback_publisher(wake_slot.publisher());
    }
    let root_ctx = dispatcher
        .capture_one_task_context()
        .map_err(|e| format!("capture root task context: {e}"))?;
    let root_namespaces = SoftRootNamespaces {
        net: root_ctx.task().net_ns().id(),
        uts: root_ctx.task().uts_ns().id(),
        pid: root_ctx.task().pid_ns_region().map(|r| r.ns_id()),
    };
    drop(root_ctx);
    let summary = drive_single_process_syscalls(
        &mut engine,
        dispatcher,
        &wake_slot,
        None,
        max_syscalls,
        |_, _, publish| publish(),
    )?;
    Ok(SoftProcessRun {
        exit_code: summary.exit_code,
        stdout: summary.stdout,
        stderr: summary.stderr,
        syscalls_dispatched: summary.syscalls_dispatched,
        reply_census: summary.reply_census,
        terminating_fault: summary.terminating_fault,
        terminal_owner: None,
        counted_enosys: summary.counted_enosys,
        vmas: summary.vmas,
        frame_inventory: summary.frame_inventory,
        root_namespaces,
        engine,
    })
}

/// A finished soft run's summary, sampled the one way every soft A64
/// driver samples it ([`finish_single_process_summary`]).
pub struct SingleProcessSummary {
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub syscalls_dispatched: u64,
    pub reply_census: Hvc2ReplyCensus,
    pub terminating_fault: Option<SoftFaultTermination>,
    pub counted_enosys: Vec<(u64, &'static str, u64)>,
    pub vmas: Vec<VmaSummary>,
    pub frame_inventory: FrameInventorySnapshot,
}

fn drive_single_process_syscalls<X, H>(
    engine: &mut SoftAarch64Engine<X>,
    dispatcher: &mut SyscallDispatcher,
    wake_slot: &SingleCarrierHandbackWait,
    mut zone: Option<&mut SoftZone>,
    max_syscalls: usize,
    signal_publish_hook: H,
) -> Result<SingleProcessSummary, String>
where
    X: SpawnExecutor + Send + 'static,
    X::Error: core::fmt::Debug,
    H: FnMut(
        SoftSignalPublishSite,
        &carrick_kernel::kernel::KernelContext,
        &mut dyn FnMut() -> Result<(), String>,
    ) -> Result<(), String>,
{
    let mut lane = SoftRootLane::new(engine, dispatcher, signal_publish_hook)?;
    let mut syscall_turns = 0usize;
    while syscall_turns < max_syscalls {
        let pre_ctx = match lane.prepare_entry(engine, dispatcher)? {
            SoftEntry::Ready(context) => context,
            SoftEntry::Finished(summary) => return Ok(*summary),
        };
        let stopped = enter_soft_root(engine, zone.as_deref(), &pre_ctx)?;
        // A turn is one settled entry: a fault the lane resolves and
        // re-enters is not one.
        if stopped.next.is_ok() {
            syscall_turns += 1;
        }
        match lane.service_stop(
            engine,
            dispatcher,
            wake_slot,
            zone.as_deref_mut(),
            &pre_ctx,
            stopped,
        )? {
            SoftLaneTurn::Continue => {}
            SoftLaneTurn::Finished(summary) => return Ok(*summary),
        }
    }

    Err(format!(
        "single-process syscall budget ({max_syscalls}) exhausted after {} dispatches",
        lane.syscalls_dispatched
    ))
}

/// The soft root's loaded lane, in the three steps the shared carrier
/// executor's lane takes for every backend (#3631, s3b commit 6): publish the
/// boundary's ingress ([`Self::prepare_entry`]), enter the guest
/// ([`enter_soft_root`]), and serve what the entry stopped on
/// ([`Self::service_stop`]). The state one run carries across its
/// boundaries lives here, not in a loop's locals, so the steps can be driven
/// one at a time.
struct SoftRootLane<H> {
    reporter: CompatReporter,
    refused_by_runner: std::collections::BTreeMap<u64, u64>,
    syscalls_dispatched: u64,
    reply_census: Hvc2ReplyCensus,
    external_signals: carrick_kernel::signal_ingress_producer::HostSignalIngressProducer,
    /// The frame inventory outlives the exiting task: the summary samples it
    /// after `exit_group` retires the task leader.
    kernel: Arc<Kernel>,
    capabilities: carrick_guest_arch::carrier_capabilities::CarrierCapabilities,
    signal_publish_hook: H,
}

/// What [`SoftRootLane::prepare_entry`] leaves the boundary as.
enum SoftEntry {
    /// The root is ready to enter under this context.
    Ready(carrick_kernel::kernel::KernelContext),
    /// A pending default action ended the run before the entry.
    Finished(Box<SingleProcessSummary>),
}

/// One stopped entry of the soft root's vCPU: what the engine surfaced, and
/// whose exit the zone settled it as.
struct SoftStopped {
    next: Result<Option<carrick_hal::RawSyscall>, TrapError>,
    exit: SoftZoneExit,
}

/// A served stop's verdict.
enum SoftLaneTurn {
    /// Enter the root again.
    Continue,
    /// The run ended with this summary.
    Finished(Box<SingleProcessSummary>),
}

/// Enter the root's vCPU once. With a zone the slot is in the guest for
/// exactly the run and is settled at the exit; a bare image's exit is always
/// the root's own.
fn enter_soft_root<X>(
    engine: &mut SoftAarch64Engine<X>,
    zone: Option<&SoftZone>,
    context: &carrick_kernel::kernel::KernelContext,
) -> Result<SoftStopped, String>
where
    X: SpawnExecutor + Send + 'static,
    X::Error: core::fmt::Debug,
{
    match zone {
        Some(zone) => {
            let next = zone.run_guest(context.thread(), || engine.next_syscall());
            let exit = zone.settle_exit()?;
            Ok(SoftStopped { next, exit })
        }
        None => Ok(SoftStopped {
            next: engine.next_syscall(),
            exit: SoftZoneExit::Root,
        }),
    }
}

impl<H> SoftRootLane<H>
where
    H: FnMut(
        SoftSignalPublishSite,
        &carrick_kernel::kernel::KernelContext,
        &mut dyn FnMut() -> Result<(), String>,
    ) -> Result<(), String>,
{
    fn new<X>(
        engine: &mut SoftAarch64Engine<X>,
        dispatcher: &SyscallDispatcher,
        signal_publish_hook: H,
    ) -> Result<Self, String>
    where
        X: SpawnExecutor + Send + 'static,
        X::Error: core::fmt::Debug,
    {
        // The frame inventory outlives the exiting task: hold the kernel so the
        // summary samples it after `exit_group` retires the task leader.
        let init_ctx = dispatcher
            .capture_one_task_context()
            .map_err(|e| format!("capture KernelContext for frame inventory: {e}"))?;
        let kernel = Arc::clone(init_ctx.kernel());
        engine
            .vm_mut()
            .bind_kernel_frame_inventory(&kernel, init_ctx.shared().mm().id());
        drop(init_ctx);
        let zone_ptr = carrick_hal::GuestVmBackend::host_ptr(
            engine.backend(),
            carrick_el1_abi::EL1_ZONE_BASE,
            std::mem::size_of::<carrick_el1_abi::ZoneTables>(),
        );
        let capabilities = match zone_ptr {
            Some(ptr) => {
                // SAFETY: this engine retains its mapped zone for the entire
                // drive; the address and length are checked by host_ptr.
                let zone = unsafe { ptr.cast::<carrick_el1_abi::ZoneTables>().as_ref() }
                    .ok_or_else(|| "soft carrier capability zone pointer is null".to_owned())?;
                zone.carrier_capabilities().ok_or_else(|| {
                    "soft carrier capabilities missing before syscall dispatch".to_owned()
                })?
            }
            // Bare images have no EL1 zone to stamp. Use the same backend-owned
            // policy source that bring_up_with_executor uses for zoned images.
            None => crate::facade::soft_carrier_capabilities()
                .map_err(|error| format!("soft bare carrier capabilities: {error}"))?,
        };

        Ok(Self {
            reporter: CompatReporter::default(),
            refused_by_runner: std::collections::BTreeMap::new(),
            syscalls_dispatched: 0,
            reply_census: Hvc2ReplyCensus::default(),
            external_signals:
                carrick_kernel::signal_ingress_producer::HostSignalIngressProducer::new(),
            kernel,
            capabilities,
            signal_publish_hook,
        })
    }

    /// End the run: sample its summary with `exit_code` as its status.
    fn finished<X>(
        &mut self,
        engine: &SoftAarch64Engine<X>,
        dispatcher: &mut SyscallDispatcher,
        exit_code: i32,
        terminating_fault: Option<SoftFaultTermination>,
    ) -> Box<SingleProcessSummary>
    where
        X: SpawnExecutor + Send + 'static,
        X::Error: core::fmt::Debug,
    {
        Box::new(finish_single_process_summary(
            engine,
            dispatcher,
            &self.kernel,
            std::mem::take(&mut self.reporter),
            &self.refused_by_runner,
            exit_code,
            self.syscalls_dispatched,
            self.reply_census,
            terminating_fault,
        ))
    }

    /// The boundary before an entry: settle owed host work, take a pending
    /// default action, and publish host signals to the root.
    fn prepare_entry<X>(
        &mut self,
        engine: &mut SoftAarch64Engine<X>,
        dispatcher: &mut SyscallDispatcher,
    ) -> Result<SoftEntry, String>
    where
        X: SpawnExecutor + Send + 'static,
        X::Error: core::fmt::Debug,
    {
        // Settle the host-work doorbell EL1 or an owed kick rang before this
        // boundary, as the runtime's binding does before its host work: left
        // set, EL1's signal checkpoint hook finds it and leaves through
        // `hvc #4` again instead of delivering (#3368). EL1 stopped
        // mid-operation re-enters first.
        if !engine.el1_operation_suspended()
            && let Some(slot) = engine.mailbox_slot()
        {
            settle_pending_host_work_for(slot, dispatcher);
        }
        let pre_ctx = dispatcher
            .capture_one_task_context()
            .map_err(|e| format!("capture KernelContext before run: {e}"))?;
        if let Some(end) = soft_root_entry_verdict(
            engine,
            dispatcher,
            &pre_ctx,
            self.capabilities.job_control(),
        )? {
            return Ok(SoftEntry::Finished(self.finished(
                engine,
                dispatcher,
                128 + end.signum,
                end.fault,
            )));
        }
        (self.signal_publish_hook)(SoftSignalPublishSite::PreEntry, &pre_ctx, &mut || {
            publish_soft_host_signals(engine, dispatcher, &pre_ctx, &mut self.external_signals)
        })?;
        soft_native_signal_checkpoint(engine, &pre_ctx)?;

        Ok(SoftEntry::Ready(pre_ctx))
    }

    /// Serve what one entry stopped on: EL1's idle exit, a fault, the
    /// root's exit, or one forwarded syscall through the kernel dispatcher.
    #[allow(
        clippy::too_many_arguments,
        reason = "one stopped entry's whole custody"
    )]
    fn service_stop<X>(
        &mut self,
        engine: &mut SoftAarch64Engine<X>,
        dispatcher: &mut SyscallDispatcher,
        wake_slot: &SingleCarrierHandbackWait,
        mut zone: Option<&mut SoftZone>,
        pre_ctx: &carrick_kernel::kernel::KernelContext,
        stopped: SoftStopped,
    ) -> Result<SoftLaneTurn, String>
    where
        X: SpawnExecutor + Send + 'static,
        X::Error: core::fmt::Debug,
    {
        let SoftStopped { next, exit } = stopped;
        if matches!(exit, SoftZoneExit::Parked { .. }) {
            if !matches!(next, Ok(None)) {
                return Err(format!(
                    "EL1's idle exit with the root parked surfaced as {next:?}"
                ));
            }
            (self.signal_publish_hook)(SoftSignalPublishSite::IdleExit, pre_ctx, &mut || {
                publish_soft_host_signals(engine, dispatcher, pre_ctx, &mut self.external_signals)
            })?;
            zone.as_deref()
                .ok_or("an idle exit with the root parked needs the soft zone")?
                .serve_idle_exit(engine, dispatcher)?;
            return Ok(SoftLaneTurn::Continue);
        }
        let mut raw = match next {
            Ok(Some(raw)) => raw,
            Ok(None) => {
                return Ok(SoftLaneTurn::Continue);
            }
            Err(err @ TrapError::EL0Fault { .. }) => {
                return match serve_soft_el0_fault(
                    engine,
                    dispatcher,
                    zone.as_deref_mut()
                        .and_then(|zone| zone.participation.as_mut()),
                    pre_ctx,
                    wake_slot,
                    err,
                )? {
                    SoftEl0FaultVerdict::Resumed => Ok(SoftLaneTurn::Continue),
                    SoftEl0FaultVerdict::Terminated(fault) => Ok(SoftLaneTurn::Finished(
                        self.finished(engine, dispatcher, 128 + fault.signum, Some(fault)),
                    )),
                };
            }
            // The in-ring root owner retired the process: its terminal
            // status is the run's result, as on the HVF executor.
            Err(TrapError::NativeRootExit { status, .. }) => {
                let (exit_code, _) = carrick_kernel::run_result::native_terminal_exit(status)
                    .ok_or_else(|| {
                        format!("native root exit status {status:?} exceeds the result domain")
                    })?;
                return Ok(SoftLaneTurn::Finished(
                    self.finished(engine, dispatcher, exit_code, None),
                ));
            }
            Err(e) => return Err(format!("engine next_syscall failed: {e}")),
        };

        let served_boundary = settle_el1_boundary_for(0, dispatcher);
        match served_boundary {
            Some(carrick_el1_abi::ServedBoundary::Completed) => {
                self.syscalls_dispatched += 1;
                self.reply_census.ring_completed += 1;
                let completed_val = raw.args[0] as i64;
                engine
                    .complete_syscall(completed_val)
                    .map_err(|e| format!("complete EL1-served syscall: {e}"))?;
                return Ok(SoftLaneTurn::Continue);
            }
            Some(
                carrick_el1_abi::ServedBoundary::ReplayOriginal { x0 }
                | carrick_el1_abi::ServedBoundary::ForwardOriginal { x0 },
            ) => {
                let orig = get_orig_arg0(0);
                raw.args[0] = if orig != 0 { orig } else { x0 };
            }
            None => {}
        }

        let nr = raw.number.raw();
        if let Some(errno) = soft_capability_refusal(&self.capabilities, &raw, engine) {
            self.syscalls_dispatched += 1;
            self.reply_census.runner_refused += 1;
            *self.refused_by_runner.entry(nr).or_default() += 1;
            engine
                .complete_syscall(errno.guest_retval())
                .map_err(|e| format!("complete_syscall({nr} refused {errno:?}): {e}"))?;
            return Ok(SoftLaneTurn::Continue);
        }

        let kernel_context = dispatcher
            .capture_one_task_context()
            .map_err(|e| format!("capture KernelContext for syscall {nr}: {e}"))?;
        let request = SyscallRequest::from_raw(raw);
        self.syscalls_dispatched += 1;

        // The root's executor dispatches under its own participation.
        let outcome = match zone
            .as_deref_mut()
            .and_then(|zone| zone.participation.as_mut())
        {
            Some(executor) => dispatcher.dispatch_with_mm_executor(
                executor,
                &kernel_context,
                request,
                &mut *engine,
                &self.reporter,
            ),
            None => dispatcher.dispatch(&kernel_context, request, &mut *engine, &self.reporter),
        }
        .map_err(|e| format!("dispatch syscall {nr} failed: {e}"))?;

        match outcome {
            DispatchOutcome::Returned { value } => {
                self.reply_census.kernel_dispatched += 1;
                complete_soft_syscall(
                    engine,
                    dispatcher,
                    &kernel_context,
                    &mut self.external_signals,
                    &mut self.signal_publish_hook,
                    value,
                )
                .map_err(|e| format!("complete_syscall({}): {e}", raw.number.raw()))?;
            }
            DispatchOutcome::Errno { errno } => {
                self.reply_census.kernel_dispatched += 1;
                complete_soft_syscall(
                    engine,
                    dispatcher,
                    &kernel_context,
                    &mut self.external_signals,
                    &mut self.signal_publish_hook,
                    errno.guest_retval(),
                )
                .map_err(|e| format!("complete_syscall({} errno): {e}", raw.number.raw()))?;
            }
            DispatchOutcome::SchedulerYield => {
                self.reply_census.kernel_dispatched += 1;
                complete_soft_syscall(
                    engine,
                    dispatcher,
                    &kernel_context,
                    &mut self.external_signals,
                    &mut self.signal_publish_hook,
                    0,
                )
                .map_err(|e| format!("complete_syscall(sched_yield): {e}"))?;
            }
            DispatchOutcome::ZoneFutexWoken { value, woken } => {
                carrick_kernel::el1_zone::hand_back(&woken);
                self.reply_census.kernel_dispatched += 1;
                complete_soft_syscall(
                    engine,
                    dispatcher,
                    &kernel_context,
                    &mut self.external_signals,
                    &mut self.signal_publish_hook,
                    value,
                )
                .map_err(|e| format!("complete_syscall(futex wake): {e}"))?;
            }
            DispatchOutcome::SetMemoryModel { tso } => {
                engine
                    .set_memory_model(tso)
                    .map_err(|e| format!("set_memory_model: {e}"))?;
                self.reply_census.kernel_dispatched += 1;
                complete_soft_syscall(
                    engine,
                    dispatcher,
                    &kernel_context,
                    &mut self.external_signals,
                    &mut self.signal_publish_hook,
                    0,
                )
                .map_err(|e| format!("complete_syscall(set_memory_model): {e}"))?;
            }
            DispatchOutcome::MapHostAlias {
                success_retval,
                transaction,
                va,
                ipa,
                len,
                payload,
                backing,
                prot,
                prot_none,
            } => {
                let alias_result = install_host_alias_with_inventory(
                    engine,
                    dispatcher,
                    zone.and_then(|zone| zone.participation.as_mut()),
                    &kernel_context,
                    transaction,
                    va,
                    ipa,
                    len,
                    &payload,
                    backing,
                    prot,
                    prot_none,
                    success_retval,
                )?;
                self.reply_census.kernel_dispatched += 1;
                complete_soft_syscall(
                    engine,
                    dispatcher,
                    &kernel_context,
                    &mut self.external_signals,
                    &mut self.signal_publish_hook,
                    alias_result,
                )
                .map_err(|e| format!("complete_syscall(MapHostAlias): {e}"))?;
            }
            DispatchOutcome::Exit { code } | DispatchOutcome::ThreadExit { code } => {
                self.reply_census.kernel_dispatched += 1;
                return Ok(SoftLaneTurn::Finished(
                    self.finished(engine, dispatcher, code, None),
                ));
            }
            DispatchOutcome::SignalDeath { signum } => {
                self.reply_census.kernel_dispatched += 1;
                return Ok(SoftLaneTurn::Finished(self.finished(
                    engine,
                    dispatcher,
                    128 + signum,
                    None,
                )));
            }
            other => {
                return Err(format!(
                    "unsupported single-process DispatchOutcome {other:?} on syscall {}",
                    raw.number.raw()
                ));
            }
        }
        Ok(SoftLaneTurn::Continue)
    }
}

/// A pending default action that ends the soft root's run before an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SoftRootEnd {
    /// The signal whose default action ends the run (status `128 + signum`).
    pub signum: i32,
    /// The synchronous fault behind it, when a settled native fault ends it.
    pub fault: Option<SoftFaultTermination>,
}

/// The boundary checks before every soft root entry, shared by every soft
/// A64 driver (#3631 L2b-2): take a pending kernel signal's default action
/// and a settled native synchronous fault's termination, then publish the
/// root's file table and revalidate its current-task record.
pub fn soft_root_entry_verdict<X>(
    engine: &mut SoftAarch64Engine<X>,
    dispatcher: &SyscallDispatcher,
    pre_ctx: &carrick_kernel::kernel::KernelContext,
    job_control: carrick_guest_arch::carrier_capabilities::JobControl,
) -> Result<Option<SoftRootEnd>, String>
where
    X: SpawnExecutor + Send + 'static,
    X::Error: core::fmt::Debug,
{
    if let Some(signum) = default_signal_death(dispatcher, pre_ctx, job_control)? {
        return Ok(Some(SoftRootEnd {
            signum,
            fault: None,
        }));
    }
    if let PendingNativeFault::DefaultTermination {
        signum,
        si_code,
        si_addr,
    } = settle_pending_native_synchronous_fault(pre_ctx.thread().control_slot(), engine)
        .map_err(|e| format!("settle pending native synchronous fault: {e}"))?
    {
        pre_ctx.thread().control_slot().clear_synchronous_fault();
        let elr = engine
            .vcpu()
            .get_reg(carrick_hal::Reg::ElrEl1)
            .unwrap_or_default();
        return Ok(Some(SoftRootEnd {
            signum,
            fault: Some(SoftFaultTermination {
                signum,
                si_code,
                fault_addr: si_addr,
                elr,
                syndrome: 0,
            }),
        }));
    }
    publish_file_table(pre_ctx);
    let tid = pre_ctx.thread().key().tid.raw();
    let _ = revalidate_current_task(
        0,
        El1TaskId::from_linux_tid(tid),
        pre_ctx.resources().files().id().raw(),
    );

    Ok(None)
}

/// After the entry's host signals were published: when the native signal
/// owner has a queued signal, enter EL1's signal checkpoint, or owe it to the
/// EL0 boundary a pending syscall return reaches (#3368).
pub fn soft_native_signal_checkpoint<X>(
    engine: &mut SoftAarch64Engine<X>,
    pre_ctx: &carrick_kernel::kernel::KernelContext,
) -> Result<(), String>
where
    X: SpawnExecutor + Send + 'static,
    X::Error: core::fmt::Debug,
{
    if pre_ctx.thread().control_slot().native_signal_owner()
        && carrick_el1_abi::signal_ingress_host().is_some_and(|queue| !queue.is_empty())
    {
        let returning = engine
            .vcpu()
            .pending_syscall_return()
            .map_err(|e| format!("pending soft syscall return: {e}"))?
            .is_some();
        if returning {
            // EL1 still owes this syscall's return: the checkpoint cannot
            // enter here without losing it. The kick that surfaced this
            // exit was settled with it, so owe the queued signal to the
            // EL0 boundary the return reaches: the run stops in EL1 on
            // this kick and the engine absorbs it there (`OwedKick`),
            // and EL0 takes the kick IRQ into the `hvc #4` boundary,
            // where the checkpoint enters. Left unowed, a root spinning
            // at EL0 never surfaces again and the signal is lost (#3368).
            carrick_hal::VcpuKick::kick(&engine.kick_handle());
        } else if engine
            .vcpu()
            .get_reg(carrick_hal::Reg::Pstate)
            .map_err(|e| format!("read soft PSTATE: {e}"))?
            & 0xf
            == 0
        {
            engine
                .vcpu_mut()
                .enter_native_signal_checkpoint_el0()
                .map_err(|e| format!("enter soft native signal checkpoint: {e}"))?;
        }
    }

    Ok(())
}

/// What the soft carrier made of one EL0 fault of its root.
pub enum SoftEl0FaultVerdict {
    /// First touch resolved it, or the owner took a signal for it: the root
    /// enters again.
    Resumed,
    /// The fault ends the run with Linux default signal death.
    Terminated(SoftFaultTermination),
}

/// Serve the root's EL0 fault `err` (a [`TrapError::EL0Fault`]) the one way
/// every soft A64 driver does (#3631 L2b-2): a settled native default
/// termination retires the run; first touch resolves it under the root's
/// executor `participation`; otherwise the lowered signal goes to the
/// owner, who injects it or terminates. Any other error is the caller's.
pub fn serve_soft_el0_fault<X>(
    engine: &mut SoftAarch64Engine<X>,
    dispatcher: &mut SyscallDispatcher,
    participation: Option<&mut MmExecutorParticipation>,
    pre_ctx: &carrick_kernel::kernel::KernelContext,
    wake_slot: &SingleCarrierHandbackWait,
    err: TrapError,
) -> Result<SoftEl0FaultVerdict, String>
where
    X: SpawnExecutor + Send + 'static,
    X::Error: core::fmt::Debug,
{
    let TrapError::EL0Fault {
        syndrome,
        elr,
        far,
        from_el0_direct,
        ..
    } = err
    else {
        return Err(format!("engine next_syscall failed: {err}"));
    };
    // If the native signal owner already settled a published
    // synchronous fault to default termination and forwarded back
    // through `Action::Forward`, retire immediately instead of
    // re-running first-touch resolution or re-publishing.
    if let Some((signum, si_code, si_addr)) =
        take_settled_native_fault_verdict(pre_ctx.thread().control_slot())
    {
        return Ok(SoftEl0FaultVerdict::Terminated(SoftFaultTermination {
            signum,
            si_code,
            fault_addr: si_addr,
            elr,
            syndrome,
        }));
    }
    let access = carrick_aarch64::esr::el0_fault_access(syndrome);
    let fault_kind = carrick_aarch64::esr::el0_fault_kind(syndrome);
    let (resolved, _owner_waits) = resolve_host_first_touch_with_owner_wait(
        engine,
        dispatcher,
        participation,
        pre_ctx,
        wake_slot,
        far,
        access,
        fault_kind,
    )?;
    if resolved {
        return Ok(SoftEl0FaultVerdict::Resumed);
    }
    if let Some((raw_signum, raw_si_code, fault_addr)) =
        carrick_aarch64::esr::lower_el0_fault(syndrome, elr, far)
    {
        let (signum, si_code) =
            classify_synchronous_fault(&*engine, dispatcher, raw_signum, raw_si_code, fault_addr);
        let interrupted_pc = from_el0_direct.then_some(elr);
        match deliver_synchronous_fault_to_owner(
            engine,
            dispatcher,
            pre_ctx,
            pre_ctx.thread().registry_id(),
            signum,
            si_code,
            fault_addr,
            interrupted_pc,
        )
        .map_err(|e| format!("deliver synchronous fault signal: {e}"))?
        {
            SynchronousFaultDelivery::Injected => return Ok(SoftEl0FaultVerdict::Resumed),
            SynchronousFaultDelivery::Terminate(term_signum) => {
                return Ok(SoftEl0FaultVerdict::Terminated(SoftFaultTermination {
                    signum: term_signum,
                    si_code,
                    fault_addr,
                    elr,
                    syndrome,
                }));
            }
            SynchronousFaultDelivery::DeliveryFault => {
                return Ok(SoftEl0FaultVerdict::Terminated(SoftFaultTermination {
                    signum: carrick_abi::LINUX_SIGSEGV,
                    si_code,
                    fault_addr,
                    elr,
                    syndrome,
                }));
            }
        }
    }
    Err(format!("engine next_syscall failed: {err}"))
}

/// The errno the soft carrier's capability profile refuses the stopped
/// syscall `raw` with (a refused fork or exec, a refused handler), its
/// arguments read from `engine`'s guest memory; `None` when the profile
/// admits it. The one capability check every soft A64 stop takes: the soft
/// root lane's and the shared executor's soft exit service.
pub fn soft_capability_refusal<X>(
    capabilities: &carrick_guest_arch::carrier_capabilities::CarrierCapabilities,
    raw: &carrick_hal::RawSyscall,
    engine: &SoftAarch64Engine<X>,
) -> Option<carrick_abi::LinuxErrno>
where
    X: SpawnExecutor + Send + 'static,
    X::Error: core::fmt::Debug,
{
    carrick_kernel::dispatch::classify_capability_refusal(
        capabilities,
        raw.number,
        &raw.args,
        |addr| {
            let bytes = engine.read_bytes(addr, 8).ok()?;
            let word = <[u8; 8]>::try_from(bytes.as_slice()).ok()?;
            Some(u64::from_le_bytes(word))
        },
    )
    .map(|refusal| refusal.errno())
}

/// Take the Linux default action of a kernel signal left deliverable at the
/// guest's return boundary (for example `SIGPIPE` from a write to a widowed
/// pipe). The runner refuses custom handlers, so the disposition is `SIG_DFL`:
/// default-ignore signals and `SIGCONT` (the process is never stopped) are
/// discarded, terminating ones end the process, and a stop signal, which has
/// no job control here, fails the run closed.
fn complete_soft_syscall<X, H>(
    engine: &mut SoftAarch64Engine<X>,
    dispatcher: &SyscallDispatcher,
    context: &carrick_kernel::kernel::KernelContext,
    external_signals: &mut carrick_kernel::signal_ingress_producer::HostSignalIngressProducer,
    signal_publish_hook: &mut H,
    value: i64,
) -> Result<(), String>
where
    X: SpawnExecutor + Send + 'static,
    X::Error: core::fmt::Debug,
    H: FnMut(
        SoftSignalPublishSite,
        &carrick_kernel::kernel::KernelContext,
        &mut dyn FnMut() -> Result<(), String>,
    ) -> Result<(), String>,
{
    if context.thread().control_slot().native_signal_owner() {
        signal_publish_hook(
            SoftSignalPublishSite::SyscallCompletion,
            context,
            &mut || publish_soft_host_signals(engine, dispatcher, context, external_signals),
        )?;
        return engine
            .complete_native_signal_return(value, true)
            .map_err(|e| e.to_string());
    }
    engine.complete_syscall(value).map_err(|e| e.to_string())
}

fn publish_soft_host_signals<X>(
    _engine: &SoftAarch64Engine<X>,
    dispatcher: &SyscallDispatcher,
    context: &carrick_kernel::kernel::KernelContext,
    external_signals: &mut carrick_kernel::signal_ingress_producer::HostSignalIngressProducer,
) -> Result<(), String>
where
    X: SpawnExecutor + Send + 'static,
    X::Error: core::fmt::Debug,
{
    use carrick_kernel::signal_ingress_producer::HostIngressTarget;

    let Some(queue) = carrick_el1_abi::signal_ingress_host() else {
        return Ok(());
    };
    let target = HostIngressTarget::from_context(context);
    let host_signal = Arc::clone(&dispatcher.host_signal);
    for _ in 0..carrick_el1_abi::SIGNAL_INGRESS_CAPACITY {
        let step = external_signals
            .publish(queue, target, |tid| host_signal.take_pending_event_for(tid))
            .map_err(|error| format!("soft host signal ingress: {error:?}"))?;
        if step != carrick_kernel::signal_ingress_producer::HostIngressStep::Published {
            break;
        }
    }
    if external_signals.entry_action(
        target,
        context.thread().registry_id(),
        host_signal.as_ref(),
    ) == carrick_kernel::signal_ingress_producer::HostSignalEntryAction::MarkPendingHostWorkAndEnter
    {
        carrick_el1_abi::mark_pending_host_work(SOFT_ZONE_SLOT.index());
    }
    Ok(())
}

fn default_signal_death(
    dispatcher: &SyscallDispatcher,
    context: &carrick_kernel::kernel::KernelContext,
    job_control: carrick_guest_arch::carrier_capabilities::JobControl,
) -> Result<Option<i32>, String> {
    let tid = context.thread().registry_id();
    while let Some(signum) = dispatcher.take_deliverable_pending(context, tid) {
        if is_default_ignore_signal(signum) || signum == carrick_abi::LINUX_SIGCONT {
            continue;
        }
        if is_default_stop_signal(signum) {
            // A stop the kernel itself queued (a background tty read, VSUSP)
            // has no refusal errno: the calls that send one are refused by
            // `classify_capability_refusal`. Never drop it silently (the
            // guest would retry its `EINTR` read forever); end the run and
            // name the carrier row.
            return Err(format!(
                "pending stop signal {signum}: carrier job control is {job_control:?}, and the single-process soft runner serves no stop"
            ));
        }
        return Ok(Some(signum));
    }
    Ok(None)
}

#[allow(clippy::too_many_arguments, reason = "one finished run's whole record")]
pub fn finish_single_process_summary<X>(
    engine: &SoftAarch64Engine<X>,
    dispatcher: &mut SyscallDispatcher,
    kernel: &Kernel,
    reporter: CompatReporter,
    refused_by_runner: &std::collections::BTreeMap<u64, u64>,
    exit_code: i32,
    syscalls_dispatched: u64,
    reply_census: Hvc2ReplyCensus,
    terminating_fault: Option<SoftFaultTermination>,
) -> SingleProcessSummary
where
    X: SpawnExecutor + Send + 'static,
    X::Error: core::fmt::Debug,
{
    let frame_inventory = kernel.frame_inventory().snapshot();
    let vmas = dispatcher
        .vma_snapshot_source()
        .snapshot(Instant::now() + Duration::from_secs(1))
        .map_or_else(|_| Vec::new(), |snap| snap.vmas);
    dispatcher.cleanup_sysv_ipc_on_process_exit();
    let mut counted_enosys = sample_el1_counted_enosys(engine);
    let mut merge_count = |nr: u64, count: u64| {
        if let Some(existing) = counted_enosys.iter_mut().find(|(n, _, _)| *n == nr) {
            existing.2 = existing.2.saturating_add(count);
        } else {
            let name = lookup_aarch64(nr).map_or("unknown", |call| call.name);
            counted_enosys.push((nr, name, count));
        }
    };
    let report = reporter.finish();
    for entry in report
        .unhandled_syscalls
        .iter()
        .chain(&report.deferred_syscalls)
    {
        merge_count(entry.number, entry.count);
    }
    for (&nr, &count) in refused_by_runner {
        merge_count(nr, count);
    }
    counted_enosys.sort_by_key(|(nr, _, _)| *nr);
    SingleProcessSummary {
        exit_code,
        stdout: dispatcher.stdout(),
        stderr: dispatcher.stderr(),
        syscalls_dispatched,
        reply_census,
        terminating_fault,
        counted_enosys,
        vmas,
        frame_inventory,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use carrick_signal_linux::HostSignalGlue as _;

    static SOFT_SIGNAL_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    struct SoftSignalGuard;

    impl Drop for SoftSignalGuard {
        fn drop(&mut self) {
            carrick_signal_linux::clear_proc_pending();
            carrick_signal_linux::clear_thread_pending();
        }
    }

    /// #3631 L2b-2 + #3833: the soft dispatcher's bridges are the same ones
    /// every product carrier hands its dispatchers (`KickerGuestTimers`), and
    /// its POSIX timers live on its carrier kernel's per-process
    /// `PosixTimerTable` / `TimerOwner` through the production
    /// `SyscallDispatcher`.
    #[test]
    fn soft_bridges_create_and_arm_a_posix_timer() {
        use carrick_kernel::compat::SyscallArgs;
        use carrick_kernel::dispatch::LinearMemory;

        let _guard = SOFT_SIGNAL_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut dispatcher = SyscallDispatcher::with_bridges(soft_bridges());
        let ctx = dispatcher
            .capture_one_task_context()
            .expect("capture root KernelContext");
        dispatcher.bind_process_timer_delivery(&ctx);
        let mut memory = LinearMemory::new(0x4000, vec![0; 0x100]);
        let reporter = CompatReporter::default();
        let mut far = [0u8; 32];
        far[16..24].copy_from_slice(&3600_i64.to_le_bytes());
        memory.write_bytes(0x4040, &far).expect("write itimerspec");

        assert_eq!(
            dispatcher
                .dispatch(
                    &ctx,
                    SyscallRequest::new(
                        carrick_abi::syscall::nr::TIMER_CREATE.raw(),
                        SyscallArgs::from(
                            [carrick_abi::LINUX_CLOCK_MONOTONIC, 0, 0x4000, 0, 0, 0,]
                        ),
                    ),
                    &mut memory,
                    &reporter,
                )
                .expect("dispatch timer_create"),
            DispatchOutcome::Returned { value: 0 }
        );
        let id = u64::from(u32::from_le_bytes(
            memory
                .read_bytes(0x4000, 4)
                .expect("read timer id")
                .try_into()
                .expect("4-byte timer id"),
        ));
        assert_eq!(id, 1, "the soft carrier allocates its own first timer id");
        assert_eq!(
            dispatcher
                .dispatch(
                    &ctx,
                    SyscallRequest::new(
                        carrick_abi::syscall::nr::TIMER_SETTIME.raw(),
                        SyscallArgs::from([id, 0, 0x4040, 0, 0, 0]),
                    ),
                    &mut memory,
                    &reporter,
                )
                .expect("dispatch timer_settime"),
            DispatchOutcome::Returned { value: 0 }
        );
        assert_eq!(
            dispatcher
                .dispatch(
                    &ctx,
                    SyscallRequest::new(
                        carrick_abi::syscall::nr::TIMER_GETTIME.raw(),
                        SyscallArgs::from([id, 0x4080, 0, 0, 0, 0]),
                    ),
                    &mut memory,
                    &reporter,
                )
                .expect("dispatch timer_gettime"),
            DispatchOutcome::Returned { value: 0 }
        );
        let cur = memory.read_bytes(0x4080, 32).expect("read cur itimerspec");
        let rem_sec = i64::from_le_bytes(cur[16..24].try_into().expect("tv_sec"));
        let rem_nsec = i64::from_le_bytes(cur[24..32].try_into().expect("tv_nsec"));
        assert!(
            rem_sec > 0 || rem_nsec > 0,
            "the armed soft timer {id} has no remaining time: ({rem_sec}, {rem_nsec})"
        );
        assert_eq!(
            dispatcher
                .dispatch(
                    &ctx,
                    SyscallRequest::new(
                        carrick_abi::syscall::nr::TIMER_DELETE.raw(),
                        SyscallArgs::from([id, 0, 0, 0, 0, 0]),
                    ),
                    &mut memory,
                    &reporter,
                )
                .expect("dispatch timer_delete"),
            DispatchOutcome::Returned { value: 0 }
        );
        assert_eq!(
            ctx.kernel().guest_timer_census(),
            carrick_hal::timer_owner::TimerOwnerCensus {
                armed: 0,
                thread_live: false,
                shut_down: false,
            },
            "deleting the last soft timer joins the carrier's timer thread"
        );
    }

    /// Minimal valid static AArch64 ELF (one executable page with a single NOP)
    /// for booting a production soft A64 carrier via [`boot_soft_root`].
    fn minimal_soft_aarch64_elf() -> Vec<u8> {
        const ENTRY_VA: u64 = 0x0040_0000;
        const A64_NOP: u32 = 0xd503_201f;
        let mut elf = vec![0u8; 0x2000];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2; // ELFCLASS64
        elf[5] = 1; // ELFDATA2LSB
        elf[6] = 1; // EV_CURRENT
        elf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        elf[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
        elf[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
        elf[24..32].copy_from_slice(&ENTRY_VA.to_le_bytes());
        elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        elf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        elf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
        let ph = 64usize;
        elf[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        elf[ph + 4..ph + 8].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
        elf[ph + 8..ph + 16].copy_from_slice(&0x1000u64.to_le_bytes()); // p_offset
        elf[ph + 16..ph + 24].copy_from_slice(&ENTRY_VA.to_le_bytes()); // p_vaddr
        elf[ph + 24..ph + 32].copy_from_slice(&ENTRY_VA.to_le_bytes()); // p_paddr
        elf[ph + 32..ph + 40].copy_from_slice(&0x1000u64.to_le_bytes()); // p_filesz
        elf[ph + 40..ph + 48].copy_from_slice(&0x1000u64.to_le_bytes()); // p_memsz
        elf[ph + 48..ph + 56].copy_from_slice(&0x1000u64.to_le_bytes()); // p_align
        elf[0x1000..0x1004].copy_from_slice(&A64_NOP.to_le_bytes());
        elf
    }

    struct BootOnlySoftExecutor;

    impl carrick_softcpu_aarch64::dispatch::ExecuteBlock for BootOnlySoftExecutor {
        type Error = String;
        type Code = ();

        fn prepare(
            &mut self,
            _block: &carrick_softcpu_aarch64::translate::TranslatedBlock,
        ) -> Result<(), Self::Error> {
            Ok(())
        }

        fn execute(
            &mut self,
            _block: &carrick_softcpu_aarch64::translate::TranslatedBlock,
            _code: &(),
            _cpu: &mut carrick_softcpu_aarch64::state::CpuState,
        ) -> Result<usize, Self::Error> {
            Err("BootOnlySoftExecutor does not execute guest blocks".to_owned())
        }
    }

    impl SpawnExecutor for BootOnlySoftExecutor {
        type Spawner = ();

        fn spawner(&self) -> Self::Spawner {}

        fn spawn(_spawner: &Self::Spawner) -> Result<Self, Self::Error> {
            Ok(Self)
        }
    }

    /// #3833: the production soft A64 carrier (`boot_soft_root` ->
    /// `SoftSeatCarrier`) binds the shared per-process `ProcessTimerDelivery`
    /// onto its carrier `Kernel`'s `PosixTimerTable` / `TimerOwner`:
    ///
    /// - a POSIX timer armed through the booted dispatcher actually FIRES from
    ///   the carrier's `TimerOwner` thread, wakes the root task, and delivers
    ///   `SIGALRM` with the exact `SI_TIMER` `si_timerid` and high-bit 64-bit
    ///   `si_value` through `rt_sigtimedwait`;
    /// - a second live soft carrier/process using `soft_bridges()` gets its own
    ///   per-process timer table starting at id 1, is refused (`EINVAL`) on the
    ///   root's timers, and delivers its own expiry only to itself;
    /// - retiring `SoftSeatCarrier` shuts down the carrier's `TimerOwner` and
    ///   joins its thread even when an external `Arc<Kernel>` clone outlives
    ///   the carrier.
    #[test]
    fn soft_a64_carrier_posix_timer_fires_on_per_process_table() {
        use carrick_kernel::compat::SyscallArgs;
        use carrick_kernel::dispatch::LinearMemory;
        use carrick_kernel::kernel::objects::TaskWakeEnrollment;

        let _guard = SOFT_SIGNAL_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let elf = minimal_soft_aarch64_elf();
        let config = SoftSingleProcessConfig::new(&elf, "/soft-timer-witness");
        let mut carrier = boot_soft_root(
            &config,
            BootOnlySoftExecutor,
            SoftRootTaskState::PublishedByPool,
        )
        .expect("boot soft root")
        .into_carrier();

        let kernel_probe = {
            let SoftRootView {
                context,
                dispatcher,
                kernel,
                ..
            } = carrier.root_view().expect("booted soft root view");
            let mut dispatcher = dispatcher.lock().expect("lock soft dispatcher");
            let mut memory = LinearMemory::new(0x4000, vec![0; 0x300]);
            let reporter = CompatReporter::default();

            // Write a sigevent (SIGEV_SIGNAL = 0, SIGALRM, asymmetric high-bit si_value)
            // so truncation or sign-extension of the 64-bit payload fails loudly.
            let expected_si_value: i64 = i64::MIN + 0x5a5a_0001;
            let mut sigev = [0u8; 16];
            sigev[0..8].copy_from_slice(&expected_si_value.to_le_bytes());
            sigev[8..12].copy_from_slice(&carrick_abi::LINUX_SIGALRM.to_le_bytes());
            sigev[12..16].copy_from_slice(&0_i32.to_le_bytes());
            memory.write_bytes(0x4000, &sigev).expect("write sigevent");

            // Create timer 1 on the soft root process.
            assert_eq!(
                dispatcher
                    .dispatch(
                        context,
                        SyscallRequest::new(
                            carrick_abi::syscall::nr::TIMER_CREATE.raw(),
                            SyscallArgs::from([
                                carrick_abi::LINUX_CLOCK_MONOTONIC,
                                0x4000,
                                0x4020,
                                0,
                                0,
                                0,
                            ]),
                        ),
                        &mut memory,
                        &reporter,
                    )
                    .expect("dispatch timer_create"),
                DispatchOutcome::Returned { value: 0 }
            );
            let root_id = u64::from(u32::from_le_bytes(
                memory
                    .read_bytes(0x4020, 4)
                    .expect("read root timer id")
                    .try_into()
                    .expect("4-byte id"),
            ));
            assert_eq!(root_id, 1, "soft root allocates from its own first id");

            // Subscribe to the task's wake before arming so wakeup is event-driven.
            let wake_gen = context.task().wake_generation();
            let (wake_tx, wake_rx) = std::sync::mpsc::channel::<()>();
            let wake_tx = std::sync::Mutex::new(Some(wake_tx));
            let wake_enrollment = context.task().subscribe_wake(
                wake_gen,
                Arc::new(move |_| {
                    if let Some(tx) = wake_tx
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .take()
                    {
                        let _ = tx.send(());
                    }
                }),
            );

            // Arm a 1 ms one-shot timer.
            let mut short_spec = [0u8; 32];
            short_spec[24..32].copy_from_slice(&1_000_000_i64.to_le_bytes());
            memory
                .write_bytes(0x4040, &short_spec)
                .expect("write short itimerspec");
            assert_eq!(
                dispatcher
                    .dispatch(
                        context,
                        SyscallRequest::new(
                            carrick_abi::syscall::nr::TIMER_SETTIME.raw(),
                            SyscallArgs::from([root_id, 0, 0x4040, 0, 0, 0]),
                        ),
                        &mut memory,
                        &reporter,
                    )
                    .expect("dispatch timer_settime"),
                DispatchOutcome::Returned { value: 0 }
            );

            // Wait for the carrier's TimerOwner thread to fire and wake the root task.
            match wake_enrollment {
                TaskWakeEnrollment::Ready(_) => {}
                TaskWakeEnrollment::Subscribed(_sub) => {
                    wake_rx
                        .recv_timeout(Duration::from_secs(5))
                        .expect("soft carrier POSIX timer must fire and wake the root task");
                }
            }

            // Consume the delivered signal + SI_TIMER payload via production rt_sigtimedwait.
            let alrm_mask = 1u64 << (carrick_abi::LINUX_SIGALRM - 1);
            memory
                .write_bytes(0x4080, &alrm_mask.to_le_bytes())
                .expect("write sigset");
            memory
                .write_bytes(0x4090, &[0u8; 16])
                .expect("write zero timespec");
            memory
                .write_bytes(0x4100, &[0xa5u8; 128])
                .expect("poison siginfo_t");
            assert_eq!(
                dispatcher
                    .dispatch(
                        context,
                        SyscallRequest::new(
                            carrick_abi::syscall::nr::RT_SIGTIMEDWAIT.raw(),
                            SyscallArgs::from([0x4080, 0x4100, 0x4090, 8, 0, 0]),
                        ),
                        &mut memory,
                        &reporter,
                    )
                    .expect("dispatch rt_sigtimedwait"),
                DispatchOutcome::Returned {
                    value: i64::from(carrick_abi::LINUX_SIGALRM),
                }
            );
            let siginfo = memory.read_bytes(0x4100, 32).expect("read siginfo_t");
            let si_signo = i32::from_le_bytes(siginfo[0..4].try_into().expect("si_signo"));
            let si_code = i32::from_le_bytes(siginfo[8..12].try_into().expect("si_code"));
            let si_timerid = i32::from_le_bytes(siginfo[16..20].try_into().expect("si_timerid"));
            let si_value = i64::from_le_bytes(siginfo[24..32].try_into().expect("si_value"));
            assert_eq!(si_signo, carrick_abi::LINUX_SIGALRM);
            assert_eq!(si_code, carrick_abi::LINUX_SI_TIMER);
            assert_eq!(si_timerid, 1);
            assert_eq!(si_value, expected_si_value);

            // Second live soft carrier/process in the same host process uses
            // its own per-process PosixTimerTable + TimerOwner and cannot see
            // or receive the first carrier's timers.
            assert_eq!(
                dispatcher
                    .dispatch(
                        context,
                        SyscallRequest::new(
                            carrick_abi::syscall::nr::TIMER_CREATE.raw(),
                            SyscallArgs::from([
                                carrick_abi::LINUX_CLOCK_MONOTONIC,
                                0,
                                0x4020,
                                0,
                                0,
                                0,
                            ]),
                        ),
                        &mut memory,
                        &reporter,
                    )
                    .expect("dispatch root second timer_create"),
                DispatchOutcome::Returned { value: 0 }
            );
            let root_second = u64::from(u32::from_le_bytes(
                memory
                    .read_bytes(0x4020, 4)
                    .expect("read root second timer id")
                    .try_into()
                    .expect("4-byte id"),
            ));
            assert_eq!(root_second, 2);

            let mut peer = SyscallDispatcher::with_bridges(soft_bridges());
            let peer_ctx = peer
                .capture_one_task_context()
                .expect("capture peer KernelContext");
            peer.bind_process_timer_delivery(&peer_ctx);
            assert_eq!(
                peer.dispatch(
                    &peer_ctx,
                    SyscallRequest::new(
                        carrick_abi::syscall::nr::TIMER_CREATE.raw(),
                        SyscallArgs::from(
                            [carrick_abi::LINUX_CLOCK_MONOTONIC, 0, 0x4020, 0, 0, 0,]
                        ),
                    ),
                    &mut memory,
                    &reporter,
                )
                .expect("dispatch peer timer_create"),
                DispatchOutcome::Returned { value: 0 }
            );
            let peer_first = u64::from(u32::from_le_bytes(
                memory
                    .read_bytes(0x4020, 4)
                    .expect("read peer timer id")
                    .try_into()
                    .expect("4-byte id"),
            ));
            assert_eq!(peer_first, 1, "peer allocates from its own first id");
            assert_eq!(
                peer.dispatch(
                    &peer_ctx,
                    SyscallRequest::new(
                        carrick_abi::syscall::nr::TIMER_GETTIME.raw(),
                        SyscallArgs::from([root_second, 0x4040, 0, 0, 0, 0]),
                    ),
                    &mut memory,
                    &reporter,
                )
                .expect("dispatch peer timer_gettime on root timer"),
                DispatchOutcome::Errno {
                    errno: carrick_abi::LINUX_EINVAL,
                },
                "peer must not read root's POSIX timer"
            );
            // Fire peer's timer and verify it lands only on peer, never on root.
            let peer_wake_gen = peer_ctx.task().wake_generation();
            let (peer_tx, peer_rx) = std::sync::mpsc::channel::<()>();
            let peer_tx = std::sync::Mutex::new(Some(peer_tx));
            let peer_wake = peer_ctx.task().subscribe_wake(
                peer_wake_gen,
                Arc::new(move |_| {
                    if let Some(tx) = peer_tx
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .take()
                    {
                        let _ = tx.send(());
                    }
                }),
            );
            assert_eq!(
                peer.dispatch(
                    &peer_ctx,
                    SyscallRequest::new(
                        carrick_abi::syscall::nr::TIMER_SETTIME.raw(),
                        SyscallArgs::from([peer_first, 0, 0x4040, 0, 0, 0]),
                    ),
                    &mut memory,
                    &reporter,
                )
                .expect("arm peer short timer"),
                DispatchOutcome::Returned { value: 0 }
            );
            match peer_wake {
                TaskWakeEnrollment::Ready(_) => {}
                TaskWakeEnrollment::Subscribed(_sub) => {
                    peer_rx
                        .recv_timeout(Duration::from_secs(5))
                        .expect("peer soft timer must fire and wake peer");
                }
            }
            assert_eq!(
                peer.dispatch(
                    &peer_ctx,
                    SyscallRequest::new(
                        carrick_abi::syscall::nr::RT_SIGTIMEDWAIT.raw(),
                        SyscallArgs::from([0x4080, 0x4100, 0x4090, 8, 0, 0]),
                    ),
                    &mut memory,
                    &reporter,
                )
                .expect("consume peer signal"),
                DispatchOutcome::Returned {
                    value: i64::from(carrick_abi::LINUX_SIGALRM),
                }
            );
            assert_eq!(
                dispatcher
                    .dispatch(
                        context,
                        SyscallRequest::new(
                            carrick_abi::syscall::nr::RT_SIGTIMEDWAIT.raw(),
                            SyscallArgs::from([0x4080, 0x4100, 0x4090, 8, 0, 0]),
                        ),
                        &mut memory,
                        &reporter,
                    )
                    .expect("root must have no leaked signal from peer"),
                DispatchOutcome::Errno {
                    errno: carrick_abi::LINUX_EAGAIN,
                }
            );
            assert_eq!(
                peer.dispatch(
                    &peer_ctx,
                    SyscallRequest::new(
                        carrick_abi::syscall::nr::TIMER_DELETE.raw(),
                        SyscallArgs::from([peer_first, 0, 0, 0, 0, 0]),
                    ),
                    &mut memory,
                    &reporter,
                )
                .expect("delete peer timer"),
                DispatchOutcome::Returned { value: 0 }
            );

            // Arm a far periodic timer on the root process and hold an Arc<Kernel>
            // across SoftSeatCarrier::retire to prove teardown closes TimerOwner.
            let mut periodic = [0u8; 32];
            periodic[8..16].copy_from_slice(&1_000_000_i64.to_le_bytes()); // it_interval = 1 ms
            periodic[16..24].copy_from_slice(&3600_i64.to_le_bytes()); // it_value = 1 hour
            memory
                .write_bytes(0x4040, &periodic)
                .expect("write periodic itimerspec");
            assert_eq!(
                dispatcher
                    .dispatch(
                        context,
                        SyscallRequest::new(
                            carrick_abi::syscall::nr::TIMER_SETTIME.raw(),
                            SyscallArgs::from([root_second, 0, 0x4040, 0, 0, 0]),
                        ),
                        &mut memory,
                        &reporter,
                    )
                    .expect("arm periodic timer before carrier retire"),
                DispatchOutcome::Returned { value: 0 }
            );
            assert_eq!(
                kernel.guest_timer_census(),
                carrick_hal::timer_owner::TimerOwnerCensus {
                    armed: 1,
                    thread_live: true,
                    shut_down: false,
                }
            );
            Arc::clone(kernel)
        };

        let engine = carrier.retire().expect("retire soft carrier");
        let after_retire = kernel_probe.guest_timer_census();
        // Drop the extra Kernel clone before the engine unmaps the EL1 region
        // (even if the assertion below fails).
        drop(kernel_probe);
        drop(engine);
        assert_eq!(
            after_retire,
            carrick_hal::timer_owner::TimerOwnerCensus {
                armed: 0,
                thread_live: false,
                shut_down: true,
            },
            "SoftSeatCarrier::retire must close the carrier kernel's TimerOwner"
        );
    }

    #[test]
    fn soft_bridges_deliver_host_sigterm_via_signal_linux() {
        let _lock = SOFT_SIGNAL_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        carrick_signal_linux::clear_proc_pending();
        carrick_signal_linux::clear_thread_pending();
        let _guard = SoftSignalGuard;

        let bridges = soft_bridges();
        assert!(
            !SoftSignalGlue::is_claimed(carrick_abi::LINUX_SIGKILL),
            "SIGKILL is uncatchable and must not be claimed"
        );
        assert!(SoftSignalGlue::is_claimed(carrick_abi::LINUX_SIGTERM));

        carrick_signal_linux::publish_process_signal(carrick_abi::LINUX_SIGTERM);
        let event = bridges
            .host_signal
            .take_pending_event_for(1)
            .expect("soft_bridges must drain host SIGTERM from carrick-signal-linux");
        assert_eq!(event.signum, carrick_abi::LINUX_SIGTERM);
    }

    /// #3531: a stop the kernel itself queued (thread-directed `SIGSTOP`, or a
    /// process-directed tty `SIGTTIN`) reaches the runner's pre-entry decision
    /// through the real dispatcher pending queues. Under `JobControl::Refused`
    /// the decision errors and names the row; ignored signals and `SIGCONT`
    /// ahead of it are discarded. The full run loop needs a separate witness
    /// (#3572).
    #[test]
    fn kernel_queued_stop_is_refused_by_soft_preentry_decision() {
        use carrick_guest_arch::carrier_capabilities::JobControl;

        for (stop, process_directed) in [
            (carrick_abi::LINUX_SIGSTOP, false),
            (carrick_abi::LINUX_SIGTTIN, true),
        ] {
            let dispatcher = SyscallDispatcher::new();
            let context = dispatcher
                .capture_one_task_context()
                .expect("capture root KernelContext");
            let tid = context.thread().registry_id();

            // Discarded signals alone never end the run.
            dispatcher.mark_signal_pending(&context, tid, carrick_abi::LINUX_SIGCONT);
            dispatcher.mark_signal_pending(&context, tid, carrick_abi::LINUX_SIGCHLD);
            assert_eq!(
                default_signal_death(&dispatcher, &context, JobControl::Refused),
                Ok(None),
                "SIGCONT and default-ignore signals are discarded before re-entry"
            );

            dispatcher.mark_signal_pending(&context, tid, carrick_abi::LINUX_SIGCHLD);
            if process_directed {
                dispatcher.mark_process_signal_pending(&context, stop);
            } else {
                dispatcher.mark_signal_pending(&context, tid, stop);
            }
            let verdict = default_signal_death(&dispatcher, &context, JobControl::Refused);
            let error = verdict.expect_err(
                "a kernel-queued stop under JobControl::Refused must end the run before re-entry",
            );
            assert!(
                error.contains(&format!("pending stop signal {stop}")) && error.contains("Refused"),
                "the refusal names the stop and the job-control row: {error}"
            );
            assert_eq!(
                dispatcher.take_deliverable_pending(&context, tid),
                None,
                "the stop was consumed by the decision, not left for re-entry"
            );
        }
    }

    #[test]
    fn soft_signal_glue_binds_pump_wake_without_refusal() {
        let _lock = SOFT_SIGNAL_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        carrick_signal_linux::clear_proc_pending();
        carrick_signal_linux::clear_thread_pending();
        let _guard = SoftSignalGuard;

        #[cfg(not(target_os = "macos"))]
        let _binding = carrick_hal::signal_pump::bind_pump_wake::<SoftSignalGlue>(Arc::new(|| {}));
        SoftSignalGlue::install_kick_handler();
        SoftSignalGlue::poke();
        assert_eq!(SoftSignalGlue::host_to_linux(15), 15);
        assert_eq!(SoftSignalGlue::linux_to_host(15), 15);
    }

    struct ScopedEl1Region {
        _storage: carrick_test_support::ZeroedBox<carrick_test_support::TestEl1Region>,
        base: usize,
    }

    impl ScopedEl1Region {
        fn install() -> Self {
            let storage = carrick_test_support::TestEl1Region::zeroed();
            let base = std::ptr::from_ref(&*storage).addr();
            record_el1_region_host_ptr(base);
            Self {
                _storage: storage,
                base,
            }
        }

        fn zone(&self) -> &'static carrick_el1_abi::ZoneTables {
            carrick_el1_abi::zone_tables().expect("installed test EL1 region publishes zone tables")
        }
    }

    impl Drop for ScopedEl1Region {
        fn drop(&mut self) {
            let _ = carrick_el1_abi::clear_el1_region_host_ptr_if(self.base);
        }
    }

    fn seed_a64_context(
        pc: u64,
        pstate: u64,
        x0: u64,
        x8: u64,
        position: carrick_guest_arch::SavedSyscallPc,
    ) -> carrick_el1_abi::Aarch64ParkedContext {
        let mut native = carrick_el1_abi::ThreadCtx::ZERO;
        native.pc = pc;
        native.pstate = pstate;
        native.x[0] = x0;
        native.x[8] = x8;
        carrick_el1_abi::Aarch64ParkedContext::trapped(native, position)
    }

    fn test_identity(tid: u64, serial: u64) -> carrick_el1_abi::ThreadIdentity {
        carrick_el1_abi::ThreadIdentity {
            tid,
            serial,
            mm: 0x4027,
            file_table: 1,
            generation: 1,
            affinity: 0,
            affinity_source: carrick_el1_abi::ThreadIdentity::default().affinity_source,
            lifecycle_page: 0,
            control_slot: 0,
        }
    }

    /// #4027 red witness: `soft_stall_census()` must never read record context
    /// without owning queue-lock authentication (`Host` records and records
    /// whose owning futex bucket or slot run-queue lock is held must report
    /// `None`, while authenticated uncontended `Parked` and `Queued` records
    /// preserve their full `(pc, pstate, x0, x8, saved_syscall_pc)` snapshot).
    #[test]
    fn soft_stall_census_requires_queue_lock_ownership_for_context_reads() {
        use carrick_el1_abi::{BoundedSpin, Claim, OwedPasses, ThreadIdentity};
        use carrick_guest_arch::SavedSyscallPc;

        let _lock = SOFT_SIGNAL_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let region = ScopedEl1Region::install();
        let zone = region.zone();
        let passes = OwedPasses::new();

        zone.drive(SOFT_ZONE_SLOT, 1, &passes);
        zone.publish_slot(SOFT_ZONE_SLOT, 0x4027, Some(0), 0, &passes);
        zone.enter_guest(SOFT_ZONE_SLOT);

        const PARKED_PC: u64 = 0x0000_7f81_2345_6780;
        const PARKED_PSTATE: u64 = 0x0000_0000_6000_1000;
        const PARKED_X0: u64 = 0xdead_beef_8000_1234;
        const PARKED_X8: u64 = 98;
        const QUEUED_PC: u64 = 0x0000_7f82_3456_7894;
        const QUEUED_PSTATE: u64 = 0x0000_0000_8000_0000;
        const QUEUED_X0: u64 = 0xcafe_babe_9000_5678;
        const QUEUED_X8: u64 = 220;
        const HOST_PC: u64 = 0x0000_7f83_4567_89a8;
        const HOST_PSTATE: u64 = 0x0000_0000_4000_0000;
        const HOST_X0: u64 = 0xfeed_face_a000_9abc;
        const HOST_X8: u64 = 93;

        // Record 1: Parked on a futex bucket.
        let parked_id = zone
            .alloc_record(test_identity(101, 201))
            .expect("alloc parked record");
        let parked_ctx = seed_a64_context(
            PARKED_PC,
            PARKED_PSTATE,
            PARKED_X0,
            PARKED_X8,
            SavedSyscallPc::AfterSyscall,
        );
        // SAFETY: freshly allocated unpublished record exclusively owned by this test.
        unsafe {
            *zone.record(parked_id).ctx_mut() = parked_ctx;
        }
        let uaddr = 0x7000_4027_u64;
        let bucket = carrick_el1_abi::ZoneTables::bucket_of_with_context(0x4027, uaddr);
        {
            let guard = zone
                .lock(bucket, &BoundedSpin(1))
                .expect("lock futex bucket");
            let seq = zone.next_seq(parked_id);
            zone.enqueue(&guard, parked_id, seq, 0x4027, uaddr, u32::MAX, 0)
                .expect("enqueue futex wait");
            zone.publish_park(parked_id, seq);
        }

        // Record 2: Queued on slot 0's run queue.
        let queued_id = zone
            .alloc_record(test_identity(102, 202))
            .expect("alloc queued record");
        let queued_ctx = seed_a64_context(
            QUEUED_PC,
            QUEUED_PSTATE,
            QUEUED_X0,
            QUEUED_X8,
            SavedSyscallPc::AtSyscall,
        );
        // SAFETY: freshly allocated unpublished record exclusively owned by this test.
        unsafe {
            *zone.record(queued_id).ctx_mut() = queued_ctx;
        }
        assert!(
            zone.requeue_preempted(SOFT_ZONE_SLOT, queued_id, &passes)
                .is_queued()
        );

        // Record 3: Host-owned (`Claim::Host`) — no queue lock protects its context.
        let host_id = zone
            .alloc_host_runnable(ThreadIdentity {
                generation: 1,
                ..test_identity(103, 203)
            })
            .expect("alloc host record");
        let host_ctx = seed_a64_context(
            HOST_PC,
            HOST_PSTATE,
            HOST_X0,
            HOST_X8,
            SavedSyscallPc::AfterSyscall,
        );
        // SAFETY: host record exclusively owned by this test.
        unsafe {
            *zone.record(host_id).ctx_mut() = host_ctx;
        }
        let host_claim = zone.record(host_id).claim();
        assert!(matches!(host_claim, Claim::Host { .. }));

        // Uncontended census: Parked and Queued report their exact 5-tuples; Host reports None.
        let uncontended = soft_stall_census();
        let expected_parked = format!(
            "({}, Parked {{ seq: 1 }}, 101, 201, false, Some(({PARKED_PC}, {PARKED_PSTATE}, {PARKED_X0}, {PARKED_X8}, Some(AfterSyscall))))",
            parked_id.raw()
        );
        let expected_queued = format!(
            "({}, Queued {{ slot: SlotId(0), seq: 1 }}, 102, 202, false, Some(({QUEUED_PC}, {QUEUED_PSTATE}, {QUEUED_X0}, {QUEUED_X8}, Some(AtSyscall))))",
            queued_id.raw()
        );
        let expected_host_none =
            format!("({}, {host_claim:?}, 103, 203, false, None)", host_id.raw());
        assert!(
            uncontended.contains(&expected_parked),
            "expected parked snapshot {expected_parked} in:\n{uncontended}"
        );
        assert!(
            uncontended.contains(&expected_queued),
            "expected queued snapshot {expected_queued} in:\n{uncontended}"
        );
        assert!(
            uncontended.contains(&expected_host_none),
            "Host record must never be read unsynchronized (expected {expected_host_none}) in:\n{uncontended}"
        );

        // Busy futex bucket lock: Parked record must be skipped (`None`), never read live.
        let bucket_guard = zone
            .lock(bucket, &BoundedSpin(1))
            .expect("hold futex bucket");
        let busy_bucket = soft_stall_census();
        drop(bucket_guard);
        let expected_parked_none = format!(
            "({}, Parked {{ seq: 1 }}, 101, 201, false, None)",
            parked_id.raw()
        );
        assert!(
            busy_bucket.contains(&expected_parked_none),
            "Parked record under busy bucket lock must be skipped (expected {expected_parked_none}) in:\n{busy_bucket}"
        );

        // Busy slot run-queue lock: Queued record must be skipped (`None`), never read live.
        let slot_guard = zone
            .slot_lock(SOFT_ZONE_SLOT, &BoundedSpin(1), &passes)
            .expect("hold slot lock");
        let busy_slot = soft_stall_census();
        drop(slot_guard);
        let expected_queued_none = format!(
            "({}, Queued {{ slot: SlotId(0), seq: 1 }}, 102, 202, false, None)",
            queued_id.raw()
        );
        assert!(
            busy_slot.contains(&expected_queued_none),
            "Queued record under busy slot lock must be skipped (expected {expected_queued_none}) in:\n{busy_slot}"
        );

        passes
            .expect_none()
            .expect("1-slot test owes no scan passes");
    }

    /// #4027 concurrent production-entry witness: two live OS threads ordered by
    /// barriers (no sleeps) drive `soft_stall_census()` while a concurrent worker
    /// wakes/switches-in, frees, and reuses record 1 across both `Parked` (futex)
    /// and `Queued` (slot run-queue) cycles. Every `Some((...))` context line
    /// emitted by `soft_stall_census()` must belong atomically to either the old
    /// or the reused incarnation — never torn or mismatched.
    #[test]
    fn soft_stall_census_concurrent_wake_and_reuse_never_returns_torn_context() {
        use carrick_el1_abi::{BoundedSpin, CurrentHandback, OwedPasses, WakeRecord};
        use carrick_guest_arch::SavedSyscallPc;
        use std::sync::Barrier;

        let _lock = SOFT_SIGNAL_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let region = ScopedEl1Region::install();
        let zone = region.zone();
        let setup_passes = OwedPasses::new();
        zone.drive(SOFT_ZONE_SLOT, 1, &setup_passes);
        zone.publish_slot(SOFT_ZONE_SLOT, 0x4027, Some(0), 0, &setup_passes);
        let here = execution_slot_for_current_thread(Some(SOFT_ZONE_SLOT.index()))
            .expect("zone slot 0 execution slot");
        zone.occupancy.vacate_any(here);
        assert!(zone.occupancy.replace(here, 0, 0x4027));
        zone.enter_guest(SOFT_ZONE_SLOT);
        setup_passes
            .expect_none()
            .expect("1-slot setup owes no passes");

        const ROUNDS: u64 = 128;
        let uaddr = 0x7000_9000_u64;
        let bucket = carrick_el1_abi::ZoneTables::bucket_of_with_context(0x4027, uaddr);

        for mode in [0u8, 1u8] {
            let start = Arc::new(Barrier::new(2));
            let done = Arc::new(Barrier::new(2));

            let census_start = Arc::clone(&start);
            let census_done = Arc::clone(&done);
            let census_thread = std::thread::spawn(move || {
                for round in 0..ROUNDS {
                    let tid_a = 1000 + round;
                    let serial_a = tid_a * 10;
                    let pc_a = 0x0000_7f10_0000_0000 | (round << 4);
                    let pstate_a = 0x6000_1000_u64;
                    let x0_a = 0xdead_beef_8000_0000 | round;
                    let x8_a = 98_u64;

                    let tid_b = 2000 + round;
                    let serial_b = tid_b * 10;
                    let pc_b = 0x0000_7f20_0000_0000 | (round << 4);
                    let pstate_b = 0x8000_2000_u64;
                    let x0_b = 0xcafe_babe_9000_0000 | round;
                    let x8_b = 220_u64;

                    let expect_a = format!(
                        "{tid_a}, {serial_a}, false, Some(({pc_a}, {pstate_a}, {x0_a}, {x8_a}, Some(AfterSyscall)))"
                    );
                    let expect_b = format!(
                        "{tid_b}, {serial_b}, false, Some(({pc_b}, {pstate_b}, {x0_b}, {x8_b}, Some(AtSyscall)))"
                    );

                    census_start.wait();
                    for _ in 0..8 {
                        let text = soft_stall_census();
                        let line = text
                            .lines()
                            .find(|l| l.starts_with("records 1..=8 "))
                            .expect("soft_stall_census must emit records line");
                        // Extract record 1's tuple from `[(1, ...), (2, ...`.
                        let rec1 = line
                            .split_once("[(1, ")
                            .and_then(|(_, rest)| rest.split_once("), (2, "))
                            .map(|(entry, _)| entry)
                            .unwrap_or_else(|| panic!("malformed records line: {line}"));
                        if rec1.contains("Some((") {
                            assert!(
                                rec1.ends_with(&expect_a) || rec1.ends_with(&expect_b),
                                "torn or mismatched soft_stall_census record 1 on mode {mode} round {round}: {rec1}"
                            );
                        }
                    }
                    census_done.wait();
                }
            });

            for round in 0..ROUNDS {
                let tid_a = 1000 + round;
                let pc_a = 0x0000_7f10_0000_0000 | (round << 4);
                let pstate_a = 0x6000_1000_u64;
                let x0_a = 0xdead_beef_8000_0000 | round;
                let x8_a = 98_u64;

                let tid_b = 2000 + round;
                let pc_b = 0x0000_7f20_0000_0000 | (round << 4);
                let pstate_b = 0x8000_2000_u64;
                let x0_b = 0xcafe_babe_9000_0000 | round;
                let x8_b = 220_u64;

                let passes = OwedPasses::new();
                let id = zone
                    .alloc_record(test_identity(tid_a, tid_a * 10))
                    .expect("alloc round record");
                assert_eq!(id.raw(), 1);
                // SAFETY: freshly allocated unpublished record.
                unsafe {
                    *zone.record(id).ctx_mut() =
                        seed_a64_context(pc_a, pstate_a, x0_a, x8_a, SavedSyscallPc::AfterSyscall);
                }
                if mode == 0 {
                    let guard = zone.lock(bucket, &BoundedSpin(u32::MAX)).unwrap();
                    let seq = zone.next_seq(id);
                    zone.enqueue(&guard, id, seq, 0x4027, uaddr, u32::MAX, 0)
                        .unwrap();
                    zone.publish_park(id, seq);
                } else {
                    assert!(
                        zone.requeue_preempted(SOFT_ZONE_SLOT, id, &passes)
                            .is_queued()
                    );
                }

                start.wait();
                if mode == 0 {
                    let mut woken = [const { WakeRecord::Empty }; 2];
                    {
                        let guard = zone.lock(bucket, &BoundedSpin(u32::MAX)).unwrap();
                        assert_eq!(zone.wake(&guard, 0x4027, uaddr, u32::MAX, 1, &mut woken), 1);
                    }
                    let _ = woken[0].take_ready(&BoundedSpin(u32::MAX), &|owned| {
                        let _ = owned.into_parts();
                    });
                } else {
                    assert_eq!(zone.switch_in(SOFT_ZONE_SLOT, &passes), Some(id));
                    // SAFETY: SOFT_ZONE_SLOT owns OnCpu record exclusively.
                    unsafe {
                        *zone.record(id).ctx_mut() = seed_a64_context(
                            0xdead_0000,
                            0,
                            0xdead_0001,
                            0,
                            SavedSyscallPc::AtSyscall,
                        );
                    }
                    assert_eq!(
                        zone.handback_current(SOFT_ZONE_SLOT, id),
                        CurrentHandback::HandedBack
                    );
                }
                zone.free_record(id);

                let reused = zone
                    .alloc_record(test_identity(tid_b, tid_b * 10))
                    .expect("realloc record 1");
                assert_eq!(reused, id);
                // SAFETY: freshly allocated unpublished record.
                unsafe {
                    *zone.record(reused).ctx_mut() =
                        seed_a64_context(pc_b, pstate_b, x0_b, x8_b, SavedSyscallPc::AtSyscall);
                }
                if mode == 0 {
                    let guard = zone.lock(bucket, &BoundedSpin(u32::MAX)).unwrap();
                    let seq = zone.next_seq(reused);
                    zone.enqueue(&guard, reused, seq, 0x4027, uaddr, u32::MAX, 0)
                        .unwrap();
                    zone.publish_park(reused, seq);
                } else {
                    assert!(
                        zone.requeue_preempted(SOFT_ZONE_SLOT, reused, &passes)
                            .is_queued()
                    );
                }

                done.wait();
                if mode == 0 {
                    let mut woken = [const { WakeRecord::Empty }; 2];
                    {
                        let guard = zone.lock(bucket, &BoundedSpin(u32::MAX)).unwrap();
                        assert_eq!(zone.wake(&guard, 0x4027, uaddr, u32::MAX, 1, &mut woken), 1);
                    }
                    let _ = woken[0].take_ready(&BoundedSpin(u32::MAX), &|owned| {
                        let _ = owned.into_parts();
                    });
                } else {
                    assert_eq!(zone.switch_in(SOFT_ZONE_SLOT, &passes), Some(reused));
                    assert_eq!(
                        zone.handback_current(SOFT_ZONE_SLOT, reused),
                        CurrentHandback::HandedBack
                    );
                }
                zone.free_record(reused);
                passes.expect_none().expect("1-slot round owes no passes");
            }

            census_thread.join().unwrap();
        }
    }
}
