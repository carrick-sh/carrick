use carrick_hal::guest_arch_binding::{
    GuestArchBinding,
    core_arch::{FrameGpa, MmGeneration, RootGpa, TaskIdentity},
};
use carrick_hal::threaded::X86_TASK_RESUME_PAYLOAD_LEN;
use carrick_hal::{TrapError, VcpuExit};
use carrick_x86::{X86Reg, X86SysReg, X86VcpuSnapshot, arch_context::X86ArchContext};

use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};

#[cfg(test)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct NoopKick;

#[cfg(test)]
impl carrick_hal::VcpuKickDyn for NoopKick {
    fn kick(&self) {}
}

/// Scalar last-stopped image and live phase. Readers never alias a `VcpuFd`.
#[derive(Default)]
pub(crate) struct CarrierCpuDebug {
    phase: AtomicU8,
    task_serial: AtomicU64,
    task_execution: AtomicU64,
    gprs: [AtomicU64; 16],
    rip: AtomicU64,
    rsp: AtomicU64,
    rflags: AtomicU64,
    rax: AtomicU64,
    cr3: AtomicU64,
    cr0: AtomicU64,
    cr4: AtomicU64,
    efer: AtomicU64,
    fs_base: AtomicU64,
    gs_base: AtomicU64,
}

impl CarrierCpuDebug {
    fn image(&self, image: &X86VcpuSnapshot) {
        for (slot, value) in self.gprs.iter().zip(image.gprs.iter()) {
            slot.store(*value, Ordering::Relaxed);
        }
        self.rip.store(image.rip, Ordering::Relaxed);
        self.rsp.store(image.rsp, Ordering::Relaxed);
        self.rflags.store(image.rflags, Ordering::Relaxed);
        self.rax.store(image.gprs[0], Ordering::Relaxed);
        self.cr3.store(image.cr3, Ordering::Release);
        self.cr0.store(image.cr0, Ordering::Relaxed);
        self.cr4.store(image.cr4, Ordering::Relaxed);
        self.efer.store(image.efer, Ordering::Relaxed);
        self.fs_base.store(image.fs_base, Ordering::Relaxed);
        self.gs_base.store(image.gs_base, Ordering::Relaxed);
    }

    fn bound(&self, task: TaskIdentity) {
        self.task_serial
            .store(task.task.raw().get(), Ordering::Relaxed);
        self.task_execution
            .store(task.execution.raw().get(), Ordering::Release);
    }

    pub(crate) fn render(&self, slot: usize) -> String {
        let phase = match self.phase.load(Ordering::Acquire) {
            1 => "running",
            2 => "stopped",
            3 => "halted",
            4 => "poisoned",
            _ => "idle",
        };
        format!(
            "cpu={slot} phase={phase} bound_task_serial={} bound_execution={} last_stopped_rip={:#x} last_stopped_rsp={:#x} last_stopped_rflags={:#x} last_stopped_rax={:#x} last_stopped_cr0={:#x} last_stopped_cr3={:#x} last_stopped_cr4={:#x} last_stopped_efer={:#x} last_stopped_fs={:#x} last_stopped_gs={:#x} last_stopped_gprs={:?}",
            self.task_serial.load(Ordering::Relaxed),
            self.task_execution.load(Ordering::Relaxed),
            self.rip.load(Ordering::Relaxed),
            self.rsp.load(Ordering::Relaxed),
            self.rflags.load(Ordering::Relaxed),
            self.rax.load(Ordering::Relaxed),
            self.cr0.load(Ordering::Relaxed),
            self.cr3.load(Ordering::Acquire),
            self.cr4.load(Ordering::Relaxed),
            self.efer.load(Ordering::Relaxed),
            self.fs_base.load(Ordering::Relaxed),
            self.gs_base.load(Ordering::Relaxed),
            std::array::from_fn::<_, 16, _>(|index| self.gprs[index].load(Ordering::Relaxed)),
        )
    }
}

mod sealed {
    pub trait Sealed {}
}

mod stop_seal {
    /// Constructible only in this crate: the CPL0 leaf's stop authority.
    pub struct Cpl0StopSeal(pub(crate) ());
}
pub(crate) use stop_seal::Cpl0StopSeal;
pub(crate) const CPL0_STOP_SEAL: Cpl0StopSeal = Cpl0StopSeal(());

/// The x86 CPL0 leaf of the stop envelope (#3948 L4b). Its crossing is the
/// forward frame copied out of a stopped CPU's private stack; only this
/// crate holds the seal that issues or discharges its receipts.
///
/// ```compile_fail,E0603
/// let _ = carrick_x86_cpl0_host::carrier_cpu::stop_seal::Cpl0StopSeal(());
/// ```
/// Without the seal a foreign crate cannot advance or issue from an issuer
/// of this leaf, even one it built itself:
/// ```compile_fail,E0061
/// use carrick_hal::carrier::stop::StopIssuer;
/// use carrick_x86_cpl0_host::carrier_cpu::Cpl0Leaf;
/// let mut stops = StopIssuer::<Cpl0Leaf>::new();
/// let _ = stops.publish_stop();
/// ```
/// ```compile_fail,E0308
/// use carrick_hal::carrier::stop::StopIssuer;
/// use carrick_x86_cpl0_host::carrier_cpu::Cpl0Leaf;
/// let mut stops = StopIssuer::<Cpl0Leaf>::new();
/// let _ = stops.publish_stop(&());
/// ```
pub struct Cpl0Leaf;

impl carrick_hal::carrier::stop::IsaLeaf for Cpl0Leaf {
    type Seal = Cpl0StopSeal;
    type Crossing = crate::cpl0_boot::Cpl0Crossing;
}

pub(crate) type Cpl0StopIssuer = carrick_hal::carrier::stop::StopIssuer<Cpl0Leaf>;

/// Physical I/O retained exclusively by the carrier CPU.
pub trait CarrierCpuIo:
    carrick_hal::CarrierCpu<
        Image = X86VcpuSnapshot,
        Reg = X86Reg,
        SysReg = X86SysReg,
        Exit = carrick_hal::VcpuExit,
    > + sealed::Sealed
{
}

/// The backend's exclusive custody. It holds no armed state of its own: its
/// arm cell, arm and disarm are the backend's, so one [`carrick_hal::ArmedKick`]
/// arms and disarms the backend exactly once (#3669).
pub struct OwnedCpuIo<
    B: carrick_hal::CarrierCpu<
            Image = X86VcpuSnapshot,
            Reg = X86Reg,
            SysReg = X86SysReg,
            Exit = carrick_hal::VcpuExit,
        >,
>(B);

impl<
    B: carrick_hal::CarrierCpu<
            Image = X86VcpuSnapshot,
            Reg = X86Reg,
            SysReg = X86SysReg,
            Exit = carrick_hal::VcpuExit,
        >,
> OwnedCpuIo<B>
{
    fn new(backend: B) -> Self {
        Self(backend)
    }
}

/// Consume a hardware backend into the neutral crate's sealed I/O custody.
/// The returned owner has no public constructor or backend accessor.
pub fn claim_carrier_cpu_io<
    B: carrick_hal::CarrierCpu<
            Image = X86VcpuSnapshot,
            Reg = X86Reg,
            SysReg = X86SysReg,
            Exit = carrick_hal::VcpuExit,
        >,
>(
    backend: B,
) -> OwnedCpuIo<B> {
    OwnedCpuIo::new(backend)
}

impl<
    B: carrick_hal::CarrierCpu<
            Image = X86VcpuSnapshot,
            Reg = X86Reg,
            SysReg = X86SysReg,
            Exit = carrick_hal::VcpuExit,
        >,
> sealed::Sealed for OwnedCpuIo<B>
{
}
impl<
    B: carrick_hal::CarrierCpu<
            Image = X86VcpuSnapshot,
            Reg = X86Reg,
            SysReg = X86SysReg,
            Exit = carrick_hal::VcpuExit,
        >,
> CarrierCpuIo for OwnedCpuIo<B>
{
}
impl<
    B: carrick_hal::CarrierCpu<
            Image = X86VcpuSnapshot,
            Reg = X86Reg,
            SysReg = X86SysReg,
            Exit = carrick_hal::VcpuExit,
        >,
> carrick_hal::CarrierCpu for OwnedCpuIo<B>
{
    type Image = X86VcpuSnapshot;
    type Reg = X86Reg;
    type SysReg = X86SysReg;
    type Kick = B::Kick;
    type Watchdog = B::Watchdog;
    type Exit = carrick_hal::VcpuExit;
    fn for_current_thread_kick() -> Self::Kick {
        B::for_current_thread_kick()
    }
    fn read_image(&self) -> Result<X86VcpuSnapshot, TrapError> {
        self.0.read_image()
    }
    fn write_image(&mut self, image: &X86VcpuSnapshot) -> Result<(), TrapError> {
        self.0.write_image(image)
    }
    fn arm_cell(&self) -> &carrick_hal::ArmCell {
        self.0.arm_cell()
    }
    fn run(
        &mut self,
        entry: carrick_hal::ArmedEntry<'_, Self::Kick>,
    ) -> Result<VcpuExit, TrapError> {
        // The guard publishes this worker as entered until the backend run
        // returns: a shutdown requested meanwhile kicks it (`ENTERED`), so it
        // must outlive the run, not just the check.
        let physical = carrick_hal::vcpu_run::PhysicalRunEntry::current();
        if physical.shutdown_requested() {
            // The entry's kick is armed on this backend. Its backend owns the
            // pending-entry cancellation (KVM immediate_exit).
            carrick_hal::VcpuKickDyn::kick(entry.kick());
        }
        let exit = self.0.run(entry);
        drop(physical);
        exit
    }
    fn complete_pending_io(&mut self) -> Result<(), TrapError> {
        self.0.complete_pending_io()
    }
    fn arm_run_kick(
        &mut self,
        kick: &Self::Kick,
        custody: carrick_hal::KickCustody,
    ) -> Result<(), TrapError> {
        self.0.arm_run_kick(kick, custody)
    }
    fn disarm_run_kick(kick: &Self::Kick, custody: carrick_hal::KickCustody) {
        B::disarm_run_kick(kick, custody)
    }
    fn physical_slot(&self) -> Option<carrick_guest_arch::CpuId> {
        self.0.physical_slot()
    }
    fn get_reg(&self, reg: X86Reg) -> Result<u64, TrapError> {
        self.0.get_reg(reg)
    }
    fn read_sys_reg(&self, reg: X86SysReg) -> Result<u64, TrapError> {
        self.0.read_sys_reg(reg)
    }
    fn write_sys_reg(&mut self, reg: X86SysReg, value: u64) -> Result<(), TrapError> {
        self.0.write_sys_reg(reg, value)
    }
    fn has_in_flight_event(&self) -> Result<bool, TrapError> {
        self.0.has_in_flight_event()
    }
}

/// Whose stopped CPU a physical doorbell is served on. The loaded and the
/// idle stop share one service arm; this names the custody that arm checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoppedSeat {
    /// The task generation the executor claimed and loaded before the run.
    Loaded(TaskIdentity),
    /// A physical peer that stopped in the guest scheduler's idle, with no
    /// host task.
    IdlePeer,
}

impl StoppedSeat {
    /// The loaded task, if the seat holds one.
    pub fn task(self) -> Option<TaskIdentity> {
        match self {
            Self::Loaded(task) => Some(task),
            Self::IdlePeer => None,
        }
    }

    /// The lane an exec settles on from this seat: only a loaded seat holds
    /// the root's custody.
    pub(crate) fn exec_settle_lane(self) -> carrick_hal::exec_owner::ExecSettleLane {
        match self {
            Self::Loaded(_) => carrick_hal::exec_owner::ExecSettleLane::RootCustody,
            Self::IdlePeer => carrick_hal::exec_owner::ExecSettleLane::Peer,
        }
    }
}

/// A stopped guest task and the reason its vCPU exited. The vCPU remains
/// loaded: the backend may still owe completion of an I/O exit on its next entry.
/// Physical doorbells remain distinct from the authenticated syscall trap.
#[derive(Debug)]
pub struct StoppedTaskExit {
    /// Present whenever the exit carries a task snapshot; `None` on every
    /// [`CarrierRunExit::Kick`] (a kick interrupts without serving a crossing)
    /// and on maintenance-root `WORK_PORT` / `NATIVE_EXEC_PORT` crossings.
    pub state: Option<X86ArchContext>,
    pub exit: CarrierRunExit,
}

#[derive(Debug, Eq, PartialEq)]
pub enum CarrierRunExit {
    SyscallTrap,
    Halt,
    Kick,
    FaultDoorbellWord(u32),
    FaultException { syndrome: u64, far: u64 },
    PhysicalDoorbell { port: u16, data: Vec<u8> },
}

impl CarrierRunExit {
    fn from_raw(raw: VcpuExit) -> Result<Self, TrapError> {
        match raw {
            VcpuExit::IoOut {
                port: carrick_x86::cpl0_entry::FORWARD_PORT,
                data,
            } => {
                if data.len() != 1 {
                    return Err(boundary_error("syscall doorbell width"));
                }
                Ok(Self::SyscallTrap)
            }
            VcpuExit::IoOut {
                port: carrick_x86::FAULT_DOORBELL_PORT,
                data,
            } => {
                let word: [u8; 4] = data
                    .try_into()
                    .map_err(|_| boundary_error("fault doorbell word width"))?;
                Ok(Self::FaultDoorbellWord(u32::from_le_bytes(word)))
            }
            VcpuExit::IoOut { port, data } => Ok(Self::PhysicalDoorbell { port, data }),
            VcpuExit::Exception { syndrome, far } => Ok(Self::FaultException { syndrome, far }),
            VcpuExit::Halt => Ok(Self::Halt),
            VcpuExit::Kicked => Ok(Self::Kick),
            VcpuExit::MmioWrite { .. } => Err(boundary_error("unexpected CPL0 MMIO exit")),
        }
    }
}

/// How a loaded CPU last stopped, which decides whether a CPL0 stop on the
/// slot's private kernel stack is a save point (#4197).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoadedStop {
    /// Loaded from a saved image and not yet run: the image is the save
    /// point it was saved at.
    Loaded,
    /// A deliberate guest exit (a doorbell, a syscall or fault record, a
    /// halt). The guest kernel crosses only outside its critical sections.
    Crossing,
    /// A host kick, which stops the CPU at any instruction: in CPL0 that can
    /// be inside a critical section holding a guest lock, such as a timer
    /// tree or a run queue.
    Interrupted,
}

enum Custody {
    Idle,
    Loaded {
        binding: GuestArchBinding,
        resume: [u8; X86_TASK_RESUME_PAYLOAD_LEN],
        pending_io: bool,
        stop: LoadedStop,
    },
    // A partial ioctl or failed readback cannot advertise detach or allow reuse.
    Poisoned,
}

/// Live descendants belong to the carrier, independently of which CPU served
/// their birth or currently holds the root task's executor lease.
type ChildBindingRecord = (GuestArchBinding, Option<carrick_el1_abi::EntryTaskKey>);
type ChildBindingMap = std::collections::BTreeMap<RootGpa, ChildBindingRecord>;
#[derive(Clone, Default)]
pub struct CarrierChildBindings(std::sync::Arc<std::sync::Mutex<ChildBindingMap>>);

impl CarrierChildBindings {
    /// Keep a lender's old root resolvable after its root task execs away.
    /// The vfork borrower still crosses from that root, but it does not own
    /// the lender's issued entry key. Fork-stock absence retires this row
    /// after the last borrower leaves.
    pub(crate) fn bind_retained_lender(&self, binding: GuestArchBinding) -> Result<(), TrapError> {
        let mut children = self
            .0
            .lock()
            .map_err(|_| boundary_error("child binding authority poisoned"))?;
        let root = binding.context().root;
        let record = (binding, None);
        if children.get(&root).is_some_and(|old| *old != record) {
            return Err(boundary_error(
                "retained lender root already has another binding",
            ));
        }
        children.insert(root, record);
        Ok(())
    }

    pub(crate) fn entry_task(
        &self,
        root: RootGpa,
    ) -> Result<Option<carrick_el1_abi::EntryTaskKey>, TrapError> {
        Ok(self
            .0
            .lock()
            .map_err(|_| boundary_error("child binding authority poisoned"))?
            .get(&root)
            .and_then(|(_, key)| *key))
    }
    /// Register an exec successor's binding under its predecessor's issued
    /// entry key (or, for the run root's own successor, without one). The
    /// exec settlement calls this before it can release the predecessor,
    /// whose binding then retires on its absence proof
    /// ([`Self::retire_absent`], #3249): a sibling may still stand on it.
    /// The key is carried only from the predecessor's own MM: a binding of
    /// another MM on the predecessor's root is a broken invariant, refused
    /// with nothing registered, as is a successor root that already names
    /// another binding.
    pub(crate) fn rebind_successor(
        &self,
        successor: GuestArchBinding,
        predecessor: Option<carrick_hal::guest_arch_binding::core_arch::AddressContext<RootGpa>>,
        root_successor: bool,
    ) -> Result<(), TrapError> {
        let mut children = self
            .0
            .lock()
            .map_err(|_| boundary_error("child binding authority poisoned"))?;
        let found = predecessor.and_then(|context| {
            children
                .get(&context.root)
                .map(|(binding, key)| (context, binding.context().mm, *key))
        });
        if let Some((context, bound_mm, _)) = found
            && bound_mm != context.mm
        {
            return Err(boundary_error(
                "exec predecessor's root names another MM's child binding",
            ));
        }
        let issued = found.and_then(|(_, _, key)| key);
        let record = match (issued, root_successor) {
            (Some(issued), _) => (successor, Some(issued)),
            (None, true) => (successor, None),
            (None, false) => {
                return Err(boundary_error(
                    "exec child successor has no issued entry key",
                ));
            }
        };
        let root = successor.context().root;
        if children.get(&root).is_some_and(|old| *old != record) {
            return Err(boundary_error(
                "live child root already has another binding",
            ));
        }
        children.insert(root, record);
        Ok(())
    }
    /// Register the exec successor of a borrowing vfork child (#3799 step
    /// 7) under the borrower's own entry key. Its predecessor root is the
    /// lender's, whose binding and key stay exactly as they were, so
    /// nothing is read from or carried off that root. A successor root that
    /// already names another binding is a broken invariant.
    pub(crate) fn bind_borrowed_successor(
        &self,
        successor: GuestArchBinding,
        key: carrick_el1_abi::EntryTaskKey,
    ) -> Result<(), TrapError> {
        let mut children = self
            .0
            .lock()
            .map_err(|_| boundary_error("child binding authority poisoned"))?;
        let record = (successor, Some(key));
        let root = successor.context().root;
        if children.get(&root).is_some_and(|old| *old != record) {
            return Err(boundary_error(
                "live child root already has another binding",
            ));
        }
        children.insert(root, record);
        Ok(())
    }
    /// Retire `root`'s binding on the fork stock's absence proof, the only
    /// retirement a live child root has (#3249). The proof says every CPU
    /// that ran the MM reloaded CR3 before publishing its absence, so no
    /// crossing can still stand on the root. A retire crossing proves
    /// nothing of the kind: a sibling of the retiring member may still be
    /// on the root, ringing its settle doorbell before its switch. A root
    /// without a binding (an unrun child, or one the root exit cleared)
    /// retires nothing; a binding of another MM is a broken invariant.
    pub(crate) fn retire_absent(
        &self,
        root: RootGpa,
        absence: &carrick_hal::fork_stock::SlotAbsence,
    ) -> Result<Option<GuestArchBinding>, TrapError> {
        let mut children = self
            .0
            .lock()
            .map_err(|_| boundary_error("child binding authority poisoned"))?;
        match children.get(&root) {
            None => Ok(None),
            Some((binding, _)) if binding.context().mm.raw().get() == absence.mm().raw() => {
                Ok(children.remove(&root).map(|(binding, _)| binding))
            }
            Some(_) => Err(boundary_error(
                "absent MM's root names another MM's child binding",
            )),
        }
    }
    fn get(&self, root: RootGpa) -> Result<Option<GuestArchBinding>, TrapError> {
        Ok(self
            .0
            .lock()
            .map_err(|_| boundary_error("child binding authority poisoned"))?
            .get(&root)
            .map(|(binding, _)| *binding))
    }
}

/// The issued run root's binding, shared by every CPU of one carrier. The
/// idle peer authenticates a root forward against it without a loaded lease,
/// so a root `execve` must replace it for all CPUs at once.
#[derive(Clone, Default)]
pub struct CarrierRootBinding(std::sync::Arc<std::sync::Mutex<Option<GuestArchBinding>>>);

impl CarrierRootBinding {
    pub fn issued(binding: GuestArchBinding) -> Self {
        Self(std::sync::Arc::new(std::sync::Mutex::new(Some(binding))))
    }

    pub fn get(&self) -> Result<Option<GuestArchBinding>, TrapError> {
        Ok(*self
            .0
            .lock()
            .map_err(|_| boundary_error("root binding authority poisoned"))?)
    }

    /// Replace the exact predecessor with its admitted exec successor. A
    /// predecessor that is no longer the root is stale and changes nothing.
    fn replace_exec(
        &self,
        predecessor: GuestArchBinding,
        successor: GuestArchBinding,
    ) -> Result<(), TrapError> {
        let mut root = self
            .0
            .lock()
            .map_err(|_| boundary_error("root binding authority poisoned"))?;
        if *root != Some(predecessor) {
            return Err(boundary_error("exec retarget names a stale root binding"));
        }
        *root = Some(predecessor.exec_successor(successor)?);
        Ok(())
    }
}

pub struct CarrierCpu<I: CarrierCpuIo> {
    io: I,
    neutral: X86VcpuSnapshot,
    custody: Custody,
    root_binding: CarrierRootBinding,
    child_bindings: CarrierChildBindings,
    maintenance_root: Option<RootGpa>,
    debug: Option<Arc<CarrierCpuDebug>>,
    /// The successor MM of a run-root exec this CPU settled whose custody
    /// move is still owed (#2142). Guest entry is refused until
    /// [`Self::retarget_loaded_exec`] moves the loaded root to it.
    root_exec_settling: Option<MmGeneration>,
    /// This seat's stop epochs and the one crossing receipt each may issue.
    stops: Cpl0StopIssuer,
}

impl<I: CarrierCpuIo> CarrierCpu<I> {
    /// A real guest entry returned: publish its stop, crossing unissued.
    fn publish_stop(&mut self) -> Result<(), TrapError> {
        self.stops
            .publish_stop(&CPL0_STOP_SEAL)
            .map(|_| ())
            .map_err(|_| boundary_error("carrier stop epochs exhausted"))
    }

    pub(crate) fn child_binding_authority(&self) -> CarrierChildBindings {
        self.child_bindings.clone()
    }
    pub fn new(io: I) -> Result<Self, TrapError> {
        Self::new_with_children(io, CarrierChildBindings::default())
    }

    fn new_with_children(io: I, child_bindings: CarrierChildBindings) -> Result<Self, TrapError> {
        let neutral = io.read_image()?;
        if neutral.xsave.is_none() {
            return Err(boundary_error("carrier CPU requires complete V1 XSAVE"));
        }
        Ok(Self {
            io,
            neutral,
            custody: Custody::Idle,
            root_binding: CarrierRootBinding::default(),
            child_bindings,
            maintenance_root: None,
            debug: None,
            root_exec_settling: None,
            stops: Cpl0StopIssuer::new(),
        })
    }

    pub fn new_with_maintenance(
        io: I,
        child_bindings: CarrierChildBindings,
        maintenance_root: Option<RootGpa>,
    ) -> Result<Self, TrapError> {
        let mut cpu = Self::new_with_children(io, child_bindings)?;
        cpu.maintenance_root = maintenance_root;
        Ok(cpu)
    }

    /// Share the issued root task, which the idle peer may find stopped in a
    /// forward without a loaded lease. Only `ProductionWorkerParts::new`
    /// calls this, with one cell issued from its own root state's binding for
    /// every CPU, so the binding that authenticates forwards cannot diverge
    /// from the root task handed to the executor, nor between CPUs after a
    /// root `execve` replaces it.
    pub(crate) fn bind_root(&mut self, root: CarrierRootBinding) {
        self.root_binding = root;
    }
    /// Share the custody's child-binding registry: the custody retires a
    /// child root's binding when the fork stock proves its absence (#3249).
    pub(crate) fn bind_children(&mut self, children: CarrierChildBindings) {
        self.child_bindings = children;
    }

    /// Move the loaded run root to its `execve` successor: the carrier's
    /// shared root binding and this CPU's loaded custody both name the
    /// successor afterwards, or neither changes. The successor's image was
    /// installed by the exec transaction; a later save validates it.
    /// The loaded run root settled its exec to `successor`: refuse guest
    /// entry until the root's custody moves there (#2142). Returns the
    /// stopped CPU's state as the successor's task state: the same CPU, in
    /// the successor's MM and root generation.
    pub(crate) fn begin_root_exec_settlement(
        &mut self,
        successor: carrick_hal::guest_arch_binding::core_arch::AddressContext<RootGpa>,
    ) -> Result<carrick_hal::threaded::X86TaskCpuStateV1, TrapError> {
        let Custody::Loaded { resume, .. } = self.custody else {
            return Err(boundary_error(
                "root exec settlement requires the loaded root",
            ));
        };
        let state = carrick_x86::arch_context::task_state_from_snapshot(
            &self.io.read_image()?,
            successor.mm,
            successor.generation,
            resume,
        )?;
        if self.root_exec_settling.replace(successor.mm).is_some() {
            return Err(boundary_error(
                "root exec settled twice before its custody moved",
            ));
        }
        Ok(state)
    }

    pub(crate) fn retarget_loaded_exec(
        &mut self,
        predecessor: GuestArchBinding,
        successor: GuestArchBinding,
    ) -> Result<(), TrapError> {
        let Custody::Loaded { binding, .. } = &mut self.custody else {
            return Err(boundary_error(
                "exec retarget requires its loaded predecessor",
            ));
        };
        if *binding != predecessor {
            return Err(boundary_error(
                "exec retarget requires its exact loaded predecessor",
            ));
        }
        if self
            .root_exec_settling
            .is_some_and(|settled| settled != successor.context().mm)
        {
            return Err(boundary_error(
                "exec retarget names another successor than the root settled",
            ));
        }
        self.root_binding.replace_exec(predecessor, successor)?;
        *binding = successor;
        self.root_exec_settling = None;
        if let Some(debug) = &self.debug {
            debug.bound(successor.task());
        }
        Ok(())
    }

    pub fn physical_slot(&self) -> Option<carrick_guest_arch::CpuId> {
        self.io.physical_slot()
    }

    /// A scheduler fixture stops inside the native kernel, potentially after
    /// it left every user MM. That boundary has no task CPU image to capture.
    pub(crate) fn fixture_run_until_kick(
        &mut self,
        task: TaskIdentity,
    ) -> Result<CarrierRunExit, TrapError> {
        if !matches!(self.custody, Custody::Loaded { binding, .. } if binding.task() == task) {
            return Err(boundary_error(
                "native fixture requires its loaded executor",
            ));
        }
        let armed = self.arm_unshared_kick()?;
        let result = armed.run(&mut self.io).and_then(CarrierRunExit::from_raw);
        drop(armed);
        if !matches!(result, Err(TrapError::ExecutionAdmissionBusy)) {
            self.publish_stop()?;
        }
        match result {
            Ok(CarrierRunExit::Kick) => {
                if let Custody::Loaded {
                    pending_io, stop, ..
                } = &mut self.custody
                {
                    *pending_io = false;
                    *stop = LoadedStop::Interrupted;
                }
                Ok(CarrierRunExit::Kick)
            }
            other => {
                self.custody = Custody::Poisoned;
                Err(boundary_error(&format!(
                    "native scheduler fixture expected a kick: {other:?}"
                )))
            }
        }
    }

    pub(crate) fn arm_idle_kick(
        &mut self,
        kick: &I::Kick,
    ) -> Result<carrick_hal::ArmedKick<I>, TrapError> {
        self.audit_unloaded_peer()?;
        carrick_hal::ArmedKick::arm(&mut self.io, kick)
    }

    pub(crate) fn arm_loaded_kick(
        &mut self,
        task: TaskIdentity,
        kick: &I::Kick,
    ) -> Result<carrick_hal::ArmedKick<I>, TrapError> {
        if !matches!(self.custody, Custody::Loaded { binding, .. } if binding.task() == task) {
            return Err(boundary_error(
                "loaded kick requires its exact task generation",
            ));
        }
        carrick_hal::ArmedKick::arm(&mut self.io, kick)
    }

    /// Arm an entry no other thread holds a kick for: a re-entry inside one
    /// boundary (a fault record's next word) or a fixture's direct run.
    /// Nothing can kick it except through the thread's shared run window,
    /// which a backend admits for every run anyway.
    pub fn arm_unshared_kick(&mut self) -> Result<carrick_hal::ArmedKick<I>, TrapError> {
        let kick = I::for_current_thread_kick();
        carrick_hal::ArmedKick::arm(&mut self.io, &kick)
    }

    /// Run the carrier's physical peer while no host task lease is claimed.
    /// This lane has no Linux task identity; only physical doorbells may be
    /// served until the in-guest scheduler hands a task back to the host.
    pub(crate) fn run_idle_peer(
        &mut self,
        armed: &carrick_hal::ArmedKick<I>,
    ) -> Result<CarrierRunExit, TrapError> {
        self.audit_unloaded_peer()?;
        if !self.is_physical_peer() {
            return Err(boundary_error(
                "only the physical peer has idle guest entry",
            ));
        }
        if let Some(debug) = &self.debug {
            debug.phase.store(1, Ordering::Release);
        }
        let result = armed.run(&mut self.io).and_then(CarrierRunExit::from_raw);
        if !matches!(result, Err(TrapError::ExecutionAdmissionBusy)) {
            self.publish_stop()?;
        }
        if let Some(debug) = &self.debug {
            debug.phase.store(
                if matches!(&result, Ok(CarrierRunExit::Halt)) {
                    3
                } else {
                    2
                },
                Ordering::Release,
            );
        }
        result
    }

    /// Lend the stopped CPU `seat` names to its physical crossing service,
    /// under that seat's own custody check.
    pub(crate) fn with_seat_io<R>(
        &mut self,
        seat: StoppedSeat,
        service: impl FnOnce(&mut I) -> Result<R, TrapError>,
    ) -> Result<R, TrapError> {
        match seat {
            StoppedSeat::Loaded(task) => self.with_stopped_io(task, service),
            StoppedSeat::IdlePeer => self.with_idle_peer_io(service),
        }
    }

    pub(crate) fn with_idle_peer_io<R>(
        &mut self,
        service: impl FnOnce(&mut I) -> Result<R, TrapError>,
    ) -> Result<R, TrapError> {
        self.audit_unloaded_peer()?;
        if !self.is_physical_peer() {
            return Err(boundary_error("physical idle service requires peer slot"));
        }
        service(&mut self.io)
    }

    /// Every CPU but the boot CPU is a physical peer (#3585): it enters the
    /// resident scheduler idle, with no host task, after boot settlement.
    pub(crate) fn is_physical_peer(&self) -> bool {
        self.physical_slot().is_some_and(|cpu| cpu.raw() != 0)
    }

    pub(crate) fn audit_unloaded_peer(&self) -> Result<(), TrapError> {
        if !self.is_physical_peer() || !matches!(self.custody, Custody::Idle) {
            return Err(boundary_error("physical peer owns a host task"));
        }
        Ok(())
    }

    /// Lend the stopped production CPU to its physical crossing service.
    /// The caller supplies the exact task generation that was loaded before
    /// guest run; a physical slot cannot manufacture a Linux task identity.
    pub(crate) fn with_stopped_io<R>(
        &mut self,
        task: TaskIdentity,
        service: impl FnOnce(&mut I) -> Result<R, TrapError>,
    ) -> Result<R, TrapError> {
        if !matches!(self.custody, Custody::Loaded { binding, .. } if binding.task() == task) {
            return Err(boundary_error(
                "physical service requires its loaded task generation",
            ));
        }
        service(&mut self.io)
    }

    /// Read-only inspection of the stopped production CPU for its exact loaded
    /// task generation (#2991 save-point classification).
    pub(crate) fn with_stopped_io_ref<R>(
        &self,
        task: TaskIdentity,
        inspect: impl FnOnce(&I) -> Result<R, TrapError>,
    ) -> Result<R, TrapError> {
        if !matches!(self.custody, Custody::Loaded { binding, .. } if binding.task() == task) {
            return Err(boundary_error(
                "physical inspection requires its loaded task generation",
            ));
        }
        inspect(&self.io)
    }

    pub(crate) fn registered_task_binding(
        &self,
        root_gpa: RootGpa,
    ) -> Result<GuestArchBinding, TrapError> {
        if let Custody::Loaded { binding, .. } = self.custody
            && binding.context().root == root_gpa
        {
            return Ok(binding);
        }
        if let Some(binding) = self.root_binding.get()?
            && binding.context().root == root_gpa
        {
            return Ok(binding);
        }
        self.child_bindings
            .get(root_gpa)?
            .ok_or_else(|| boundary_error("unregistered forward CR3"))
    }

    /// Lend the stopped CPU to a forward together with the binding of the
    /// task actually stopped in it. On a production CPU that is the
    /// registered binding of the live CR3, which must name `task`; the idle
    /// peer may serve it without a loaded task lease.
    pub(crate) fn with_forward_io<R>(
        &mut self,
        task: TaskIdentity,
        service: impl FnOnce(&mut I, GuestArchBinding, &mut Cpl0StopIssuer) -> Result<R, TrapError>,
    ) -> Result<R, TrapError> {
        if self.is_physical_peer() && matches!(self.custody, Custody::Idle) {
            self.audit_unloaded_peer()?;
        } else if !matches!(self.custody, Custody::Loaded { .. }) {
            return Err(boundary_error(
                "physical service requires its loaded task generation",
            ));
        }
        let active = if self.io.physical_slot().is_some() {
            let live_root = self.io.get_reg(X86Reg::Cr3)? & !0xfff;
            let root_gpa = RootGpa::page_aligned(FrameGpa::new(live_root))
                .ok_or_else(|| boundary_error("unaligned forward CR3"))?;
            let active = self.registered_task_binding(root_gpa)?;
            if active.task() != task {
                return Err(boundary_error(
                    "physical service requires its loaded task generation",
                ));
            }
            active
        } else {
            let Custody::Loaded { binding, .. } = self.custody else {
                return Err(boundary_error(
                    "physical service requires its loaded task generation",
                ));
            };
            if binding.task() != task {
                return Err(boundary_error(
                    "physical service requires its loaded task generation",
                ));
            }
            binding
        };
        service(&mut self.io, active, &mut self.stops)
    }

    pub(crate) fn attach_debug(&mut self, debug: Arc<CarrierCpuDebug>) {
        debug.image(&self.neutral);
        self.debug = Some(debug);
    }
    pub fn register_child_binding(&mut self, binding: GuestArchBinding) -> Result<(), TrapError> {
        let mut children = self
            .child_bindings
            .0
            .lock()
            .map_err(|_| boundary_error("child binding authority poisoned"))?;
        let root = binding.context().root;
        if children.get(&root).is_some_and(|(old, _)| *old != binding) {
            return Err(boundary_error(
                "live child root already has another binding",
            ));
        }
        children.insert(root, (binding, None));
        Ok(())
    }
    pub fn register_child_binding_with_entry_task(
        &mut self,
        binding: GuestArchBinding,
        entry_task: carrick_el1_abi::EntryTaskKey,
    ) -> Result<(), TrapError> {
        if entry_task.raw() == 0 {
            return Err(boundary_error("unissued child entry task"));
        }
        let mut children = self
            .child_bindings
            .0
            .lock()
            .map_err(|_| boundary_error("child binding authority poisoned"))?;
        let root = binding.context().root;
        if children
            .get(&root)
            .is_some_and(|old| *old != (binding, Some(entry_task)))
        {
            return Err(boundary_error(
                "live child root already has another binding",
            ));
        }
        children.insert(root, (binding, Some(entry_task)));
        Ok(())
    }
    pub fn registered_child_entry_task(
        &self,
        root: RootGpa,
    ) -> Result<Option<carrick_el1_abi::EntryTaskKey>, TrapError> {
        Ok(self
            .child_bindings
            .0
            .lock()
            .map_err(|_| boundary_error("child binding authority poisoned"))?
            .get(&root)
            .and_then(|(_, key)| *key))
    }
    /// Test-only: production retires a child root only on its absence
    /// proof (`CarrierChildBindings::retire_absent`, #3249).
    #[cfg(test)]
    pub(crate) fn unregister_child_binding(
        &mut self,
        root: RootGpa,
    ) -> Result<Option<GuestArchBinding>, TrapError> {
        Ok(self
            .child_bindings
            .0
            .lock()
            .map_err(|_| boundary_error("child binding authority poisoned"))?
            .remove(&root)
            .map(|(binding, _)| binding))
    }
    /// Read-only template, never a task or MM owner capability.
    pub fn neutral_image(&self) -> &X86VcpuSnapshot {
        &self.neutral
    }
    pub fn load(&mut self, context: X86ArchContext) -> Result<(), TrapError> {
        self.audit_idle()?;
        let binding = context.binding();
        binding.validate_x86(context.state())?;
        let mut resume = [0; X86_TASK_RESUME_PAYLOAD_LEN];
        resume.copy_from_slice(context.state().resume_payload());
        let expected = context.hardware_image();
        self.custody = Custody::Poisoned;
        self.io.write_image(&expected)?;
        audit_image(&self.io.read_image()?, &expected)?;
        if let Some(debug) = &self.debug {
            debug.image(&expected);
            debug.bound(binding.task());
            debug.phase.store(2, Ordering::Release);
        }
        self.stops.publish_load(&CPL0_STOP_SEAL);
        self.custody = Custody::Loaded {
            binding,
            resume,
            pending_io: false,
            stop: LoadedStop::Loaded,
        };
        Ok(())
    }
    /// Run one exclusively loaded task until the next physical exit. A failed
    /// guest run or malformed exit poisons custody. A refusal before physical
    /// entry leaves the stopped image and pending backend I/O in place.
    /// The vCPU remains loaded until the caller settles any pending backend I/O.
    pub fn run_loaded(
        &mut self,
        task: TaskIdentity,
        armed: &carrick_hal::ArmedKick<I>,
    ) -> Result<StoppedTaskExit, TrapError> {
        if !matches!(self.custody, Custody::Loaded { binding, .. } if binding.task() == task) {
            return Err(boundary_error(
                "carrier run requires its exact loaded task generation",
            ));
        }
        if self.root_exec_settling.is_some() {
            return Err(boundary_error(
                "carrier run refused: the root's exec settlement is not consumed",
            ));
        }
        let previous_phase = self
            .debug
            .as_ref()
            .map(|debug| debug.phase.swap(1, Ordering::AcqRel));
        let raw = match armed.run(&mut self.io) {
            Ok(exit) => exit,
            Err(error @ TrapError::ExecutionAdmissionBusy) => {
                if let Some((debug, phase)) = self.debug.as_ref().zip(previous_phase) {
                    debug.phase.store(phase, Ordering::Release);
                }
                return Err(error);
            }
            Err(error) => {
                if let Some(debug) = &self.debug {
                    debug.phase.store(4, Ordering::Release);
                }
                self.custody = Custody::Poisoned;
                return Err(error);
            }
        };
        self.publish_stop()?;
        let pending_io = matches!(raw, VcpuExit::IoOut { .. });
        let exit = match CarrierRunExit::from_raw(raw) {
            Ok(exit) => exit,
            Err(error) => {
                self.custody = Custody::Poisoned;
                return Err(error);
            }
        };
        let (binding, resume) = match self.custody {
            Custody::Loaded {
                binding, resume, ..
            } => (binding, resume),
            _ => return Err(boundary_error("carrier run lost loaded task custody")),
        };
        let image = match self.io.read_image() {
            Ok(image) => image,
            Err(error) => {
                self.custody = Custody::Poisoned;
                return Err(error);
            }
        };
        if let Some(debug) = &self.debug {
            debug.image(&image);
            debug.phase.store(
                if matches!(&exit, CarrierRunExit::Halt) {
                    3
                } else {
                    2
                },
                Ordering::Release,
            );
        }
        let stopped_root = image.cr3 & !0xfff;
        let on_maintenance_root = self
            .maintenance_root
            .is_some_and(|root| root.address().raw() == stopped_root);
        if matches!(&exit, CarrierRunExit::Kick) {
            // A kick interrupts the CPU wherever it stands; it is not a
            // crossing, so nothing is served on its behalf and no root has
            // to authenticate it. CPL0 may stand on the loaded root, a
            // descendant's root, a child's root it is still retiring after
            // the retire crossing, or the maintenance root (its idle
            // scheduler at HLT after `leave_space`) (#2962). The kick keeps
            // loaded custody and captures no snapshot: a save attributes the
            // stopped image itself (`save_and_detach`), and the executor
            // saves only where `can_save_loaded` holds and the stop is a
            // save point: a kicked CPL0 stop may be mid critical section.
            self.custody = Custody::Loaded {
                binding,
                resume,
                pending_io,
                stop: LoadedStop::Interrupted,
            };
            return Ok(StoppedTaskExit { state: None, exit });
        }
        if on_maintenance_root
            && matches!(
                &exit,
                CarrierRunExit::PhysicalDoorbell {
                    port: carrick_x86::cpl0_entry::WORK_PORT
                        | carrick_el1_abi::NATIVE_EXEC_PORT
                        | carrick_el1_abi::NATIVE_SPACE_RETIRED_PORT
                        | carrick_x86::cpl0_entry::FATAL_PORT
                        | carrick_core_abi::NATIVE_RUN_FAILURE_PORT,
                    ..
                }
            )
        {
            // Exit work can be published after the last child has left its
            // process root, an exec settlement crosses after leaving the
            // predecessor root, and a retired space's entry retirement can
            // cross after its last slot left it (#3030). A CPL0 fatal can be
            // raised from the idle scheduler after `leave_space` (an idle
            // CPU whose ICR never accepts its owed IPI, #3129): the executor
            // decodes it as on any root. Only the boot-published maintenance
            // root may stand here; it has no user task snapshot to save.
            self.custody = Custody::Loaded {
                binding,
                resume,
                pending_io,
                stop: LoadedStop::Crossing,
            };
            return Ok(StoppedTaskExit { state: None, exit });
        }
        let target_binding = match &exit {
            // CPL0 schedules descendants in-zone without changing the
            // executor's loaded task. Every physical crossing uses the
            // registered live root, not just child retirement. The service
            // independently authenticates its CPL0 binding and generation.
            CarrierRunExit::PhysicalDoorbell { port, .. } => {
                let retire = *port == carrick_el1_abi::NATIVE_CHILD_RETIRE_PORT;
                self.stopped_binding(
                    binding,
                    &image,
                    !retire,
                    if retire {
                        "child retire"
                    } else {
                        "physical crossing"
                    },
                )
            }
            // A descendant's syscall or user fault stops on its own root
            // after CPL0 switches CR3 in zone, without changing the
            // executor's loaded root task: its record is captured from the
            // live child.
            CarrierRunExit::SyscallTrap
            | CarrierRunExit::FaultDoorbellWord(_)
            | CarrierRunExit::FaultException { .. } => {
                self.stopped_binding(binding, &image, true, "forward")
            }
            _ => Ok(binding),
        }
        .inspect_err(|_| self.custody = Custody::Poisoned)?;
        let state = match X86ArchContext::capture(target_binding, &image, resume).map_err(|error| {
                let context = target_binding.context();
                boundary_error(&format!(
                    "stopped CPU image after {exit:?}: {error}; expected root {:#x}, actual CR3 {:#x}, RSP {:#x}, saved GPR7 {:#x}, expected MM {}, context {}",
                    context.root.address().raw(), image.cr3, image.rsp, image.gprs[7],
                    context.mm.raw(), context.generation.raw()
                ))
            }) {
            Ok(state) => state,
            Err(error) => {
                self.custody = Custody::Poisoned;
                return Err(error);
            }
        };
        self.custody = Custody::Loaded {
            binding,
            resume,
            pending_io,
            stop: LoadedStop::Crossing,
        };
        Ok(StoppedTaskExit {
            state: Some(state),
            exit,
        })
    }
    /// The binding of the task actually stopped in the CPU: the loaded one
    /// when the live CR3 is its root (and `root_wins`), otherwise the child
    /// registered for that root. An unregistered root is refused.
    fn stopped_binding(
        &self,
        loaded: GuestArchBinding,
        image: &X86VcpuSnapshot,
        root_wins: bool,
        what: &str,
    ) -> Result<GuestArchBinding, TrapError> {
        let root_gpa = RootGpa::page_aligned(FrameGpa::new(image.cr3 & !0xfff))
            .ok_or_else(|| boundary_error(&format!("unaligned {what} CR3")))?;
        if root_wins && root_gpa == loaded.context().root {
            return Ok(loaded);
        }
        self.child_bindings.get(root_gpa)?.ok_or_else(|| {
            boundary_error(&format!(
                "unregistered {what} CR3: root {:#x}, rip {:#x}",
                root_gpa.address().raw(),
                image.rip,
            ))
        })
    }
    pub fn save_and_detach(&mut self, task: TaskIdentity) -> Result<X86ArchContext, TrapError> {
        let (binding, resume, pending_io) = match self.custody {
            Custody::Loaded {
                binding,
                resume,
                pending_io,
                ..
            } if binding.task() == task => (binding, resume, pending_io),
            _ => {
                return Err(boundary_error(
                    "carrier detach requires its exact loaded task generation",
                ));
            }
        };
        // Validate before mutating custody: detaching with an in-flight
        // exception/interrupt/NMI or interrupt shadow would wipe CR2 on neutral
        // reset or strand the event on this physical CPU (#2991).
        if self.io.has_in_flight_event()? {
            return Err(boundary_error(
                "carrier detach refused with in-flight architectural event or interrupt shadow",
            ));
        }
        // Until the read/save/reset/audit transaction completes the CPU is
        // poisoned, even if a read or a checked snapshot fails before a write.
        self.custody = Custody::Poisoned;
        if pending_io {
            self.io.complete_pending_io()?;
        }
        let image = self.io.read_image()?;
        let stopped_binding = self.stopped_binding(binding, &image, true, "detach")?;
        let saved = X86ArchContext::capture(stopped_binding, &image, resume)?;
        self.io.write_image(&self.neutral)?;
        audit_image(&self.io.read_image()?, &self.neutral)?;
        self.custody = Custody::Idle;
        if let Some(debug) = &self.debug {
            debug.image(&self.neutral);
            debug.task_serial.store(0, Ordering::Relaxed);
            debug.task_execution.store(0, Ordering::Release);
            debug.phase.store(0, Ordering::Release);
        }
        Ok(saved)
    }
    /// How `task`'s loaded CPU last stopped (#4197). A CPL0 stop by
    /// [`LoadedStop::Interrupted`] may be inside a guest critical section,
    /// so it is no save point even where [`Self::can_save_loaded`] holds.
    pub fn loaded_stop(&self, task: TaskIdentity) -> Result<LoadedStop, TrapError> {
        match self.custody {
            Custody::Loaded { binding, stop, .. } if binding.task() == task => Ok(stop),
            _ => Err(boundary_error(
                "carrier stop check requires its exact loaded task generation",
            )),
        }
    }
    /// Whether the loaded CPU stands on `task`'s own root address space, so
    /// [`Self::save_and_detach`] produces an image that reloads under the
    /// lease's binding. A user stop and a CPL0 supervisor stop both qualify:
    /// the save captures the slot's kernel stack, and the image resumes on
    /// this slot exactly where it stopped. On `maintenance_root` or a forked
    /// child's root there is no reloadable image for this lease (#2962).
    /// Reloadable is not the same as a save point: a kicked CPL0 stop can
    /// hold a guest lock ([`Self::loaded_stop`], #4197).
    pub fn can_save_loaded(&self, task: TaskIdentity) -> Result<bool, TrapError> {
        let Custody::Loaded { binding, .. } = self.custody else {
            return Err(boundary_error(
                "carrier save check requires its exact loaded task generation",
            ));
        };
        if binding.task() != task {
            return Err(boundary_error(
                "carrier save check requires its exact loaded task generation",
            ));
        }
        let cr3 = self.io.get_reg(X86Reg::Cr3)?;
        Ok((cr3 & !0xfff) == binding.context().root.address().raw())
    }
    /// Current hardware CR3 root GPA of this CPU.
    pub fn live_root(&self) -> Result<RootGpa, TrapError> {
        let cr3 = self.io.get_reg(X86Reg::Cr3)?;
        RootGpa::page_aligned(FrameGpa::new(cr3 & !0xfff))
            .ok_or_else(|| boundary_error("unaligned live CR3"))
    }
    /// Boot-published maintenance root, if this CPU carries one.
    pub const fn maintenance_root(&self) -> Option<RootGpa> {
        self.maintenance_root
    }
    /// The task and address binding currently holding loaded custody, if any.
    pub const fn loaded_binding(&self) -> Option<GuestArchBinding> {
        match self.custody {
            Custody::Loaded { binding, .. } => Some(binding),
            Custody::Idle | Custody::Poisoned => None,
        }
    }
    /// Whether `root` currently has a registered live child binding.
    pub fn has_child_binding(&self, root: RootGpa) -> Result<bool, TrapError> {
        Ok(self.child_bindings.get(root)?.is_some())
    }
    /// Detach and reset the hardware CPU to its neutral image during carrier
    /// shutdown without requiring the stopped CPU to stand on a user task
    /// root (`maintenance_root` or in-zone CPL0 state has no reloadable user
    /// snapshot, and the closing pool cancels dormant leases without reload).
    pub fn reset_for_shutdown(&mut self, task: TaskIdentity) -> Result<(), TrapError> {
        let pending_io = match self.custody {
            Custody::Loaded {
                binding,
                pending_io,
                ..
            } if binding.task() == task => pending_io,
            _ => {
                return Err(boundary_error(
                    "carrier shutdown reset requires its exact loaded task generation",
                ));
            }
        };
        self.custody = Custody::Poisoned;
        if pending_io {
            self.io.complete_pending_io()?;
        }
        self.io.write_image(&self.neutral)?;
        audit_image(&self.io.read_image()?, &self.neutral)?;
        self.custody = Custody::Idle;
        if let Some(debug) = &self.debug {
            debug.image(&self.neutral);
            debug.task_serial.store(0, Ordering::Relaxed);
            debug.task_execution.store(0, Ordering::Release);
            debug.phase.store(0, Ordering::Release);
        }
        Ok(())
    }
    pub fn audit_idle(&self) -> Result<(), TrapError> {
        if !matches!(self.custody, Custody::Idle) {
            return Err(boundary_error(
                "carrier CPU still owns a task or failed detach",
            ));
        }
        audit_image(&self.io.read_image()?, &self.neutral)
    }
}
fn boundary_error(message: &str) -> TrapError {
    TrapError::Hypervisor(message.into())
}
fn audit_image(actual: &X86VcpuSnapshot, expected: &X86VcpuSnapshot) -> Result<(), TrapError> {
    if actual.gprs != expected.gprs
        || actual.rip != expected.rip
        || actual.rsp != expected.rsp
        || actual.rflags != expected.rflags
        || actual.cr0 != expected.cr0
        || actual.cr3 != expected.cr3
        || actual.cr4 != expected.cr4
        || actual.efer != expected.efer
        || actual.fs_base != expected.fs_base
        || actual.gs_base != expected.gs_base
        || actual.xsave != expected.xsave
    {
        return Err(boundary_error(
            "carrier CPU readback differs from its complete expected image",
        ));
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// A fixture entry with a kick no other thread holds.
    fn run_armed<I: CarrierCpuIo>(
        cpu: &mut CarrierCpu<I>,
        task: TaskIdentity,
    ) -> Result<StoppedTaskExit, TrapError> {
        let armed = cpu.arm_unshared_kick()?;
        cpu.run_loaded(task, &armed)
    }
    use carrick_hal::guest_arch_binding::core_arch::*;
    use carrick_hal::threaded::{X86_TASK_RESUME_MAGIC, X86TaskCpuStateV1};
    use std::num::NonZeroU64;
    use std::sync::atomic::AtomicUsize;

    pub(crate) struct UnusedWatchdog;
    impl carrick_hal::CarrierWatchdog for UnusedWatchdog {
        fn start() -> Self {
            panic!("unused test watchdog")
        }
        fn during_guest<T>(&self, _: impl FnOnce() -> T) -> T {
            panic!("unused test watchdog")
        }
        fn expired(&self) -> bool {
            panic!("unused test watchdog")
        }
    }
    /// One backend's arm ledger: what its kick saw, per backend instance.
    #[derive(Clone, Default)]
    struct ArmLedger {
        armed: Arc<AtomicU64>,
        disarmed: Arc<AtomicU64>,
        live: Arc<std::sync::atomic::AtomicBool>,
        entered_unarmed: Arc<AtomicU64>,
        entered: Arc<AtomicU64>,
    }
    impl carrick_hal::VcpuKickDyn for ArmLedger {
        fn kick(&self) {}
    }
    /// A backend that records its own arm, disarm and entries, wrapped in the
    /// production [`OwnedCpuIo`] custody the KVM and soft x86 lanes use.
    struct LedgerIo {
        arm: carrick_hal::ArmCell,
        ledger: ArmLedger,
    }
    impl carrick_hal::CarrierCpu for LedgerIo {
        type Image = X86VcpuSnapshot;
        type Reg = X86Reg;
        type SysReg = X86SysReg;
        type Watchdog = UnusedWatchdog;
        type Exit = VcpuExit;
        type Kick = ArmLedger;
        fn for_current_thread_kick() -> Self::Kick {
            ArmLedger::default()
        }
        fn read_image(&self) -> Result<X86VcpuSnapshot, TrapError> {
            Err(boundary_error("ledger backend has no image"))
        }
        fn write_image(&mut self, _: &X86VcpuSnapshot) -> Result<(), TrapError> {
            Ok(())
        }
        fn arm_cell(&self) -> &carrick_hal::ArmCell {
            &self.arm
        }
        fn run(
            &mut self,
            _: carrick_hal::ArmedEntry<'_, Self::Kick>,
        ) -> Result<VcpuExit, TrapError> {
            self.ledger.entered.fetch_add(1, Ordering::SeqCst);
            if !self.ledger.live.load(Ordering::SeqCst) {
                self.ledger.entered_unarmed.fetch_add(1, Ordering::SeqCst);
            }
            Ok(VcpuExit::Kicked)
        }
        fn complete_pending_io(&mut self) -> Result<(), TrapError> {
            Ok(())
        }
        fn arm_run_kick(
            &mut self,
            kick: &Self::Kick,
            _: carrick_hal::KickCustody,
        ) -> Result<(), TrapError> {
            kick.armed.fetch_add(1, Ordering::SeqCst);
            kick.live.store(true, Ordering::SeqCst);
            Ok(())
        }
        fn disarm_run_kick(kick: &Self::Kick, _: carrick_hal::KickCustody) {
            kick.disarmed.fetch_add(1, Ordering::SeqCst);
            kick.live.store(false, Ordering::SeqCst);
        }
        fn physical_slot(&self) -> Option<carrick_guest_arch::CpuId> {
            None
        }
        fn get_reg(&self, _: X86Reg) -> Result<u64, TrapError> {
            Ok(0)
        }
        fn read_sys_reg(&self, _: X86SysReg) -> Result<u64, TrapError> {
            Ok(0)
        }
        fn write_sys_reg(&mut self, _: X86SysReg, _: u64) -> Result<(), TrapError> {
            Ok(())
        }
    }
    fn ledger_io() -> (OwnedCpuIo<LedgerIo>, ArmLedger) {
        let ledger = ArmLedger::default();
        let io = claim_carrier_cpu_io(LedgerIo {
            arm: carrick_hal::ArmCell::new(),
            ledger: ledger.clone(),
        });
        (io, ledger)
    }

    /// #3669 P0 1: one arm through the production custody wrapper arms and
    /// disarms its backend exactly once, and neither a later arm nor the
    /// wrapper's own drop disarms it again.
    #[test]
    fn owned_cpu_io_disarms_its_backend_exactly_once_per_arm() {
        let (mut owned, ledger) = ledger_io();
        let armed = carrick_hal::ArmedKick::arm(&mut owned, &ledger).expect("arm");
        assert!(matches!(armed.run(&mut owned), Ok(VcpuExit::Kicked)));
        drop(armed);
        assert_eq!(ledger.armed.load(Ordering::SeqCst), 1);
        assert_eq!(ledger.disarmed.load(Ordering::SeqCst), 1);
        let again = carrick_hal::ArmedKick::arm(&mut owned, &ledger).expect("re-arm");
        assert_eq!(
            ledger.disarmed.load(Ordering::SeqCst),
            1,
            "re-arming must not disarm the backend a second time"
        );
        assert!(matches!(again.run(&mut owned), Ok(VcpuExit::Kicked)));
        drop(again);
        drop(owned);
        assert_eq!(ledger.armed.load(Ordering::SeqCst), 2);
        assert_eq!(ledger.disarmed.load(Ordering::SeqCst), 2);
        assert_eq!(ledger.entered.load(Ordering::SeqCst), 2);
        assert_eq!(ledger.entered_unarmed.load(Ordering::SeqCst), 0);
    }

    /// #3669 P0 1 and 2, the review's probe: after slot 0's token drops,
    /// slot 1's live token cannot enter slot 0 (it would run disarmed), and
    /// dropping slot 0 never disarms again behind slot 1's live arm.
    #[test]
    fn owned_cpu_io_refuses_another_slots_token_after_its_own_dropped() {
        let (mut owned0, ledger0) = ledger_io();
        let (mut owned1, ledger1) = ledger_io();
        let armed0 = carrick_hal::ArmedKick::arm(&mut owned0, &ledger0).expect("arm 0");
        let armed1 = carrick_hal::ArmedKick::arm(&mut owned1, &ledger1).expect("arm 1");
        drop(armed0);
        assert!(matches!(
            armed1.run(&mut owned0),
            Err(TrapError::ArmedKickRefused(
                carrick_hal::ArmRefusal::ForeignCpu
            ))
        ));
        assert_eq!(ledger0.entered.load(Ordering::SeqCst), 0);
        drop(owned0);
        assert_eq!(ledger0.disarmed.load(Ordering::SeqCst), 1);
        assert!(
            ledger1.live.load(Ordering::SeqCst),
            "dropping slot 0 must leave slot 1's arm live"
        );
        assert!(matches!(armed1.run(&mut owned1), Ok(VcpuExit::Kicked)));
        assert_eq!(ledger1.entered_unarmed.load(Ordering::SeqCst), 0);
        drop(armed1);
        assert_eq!(ledger1.disarmed.load(Ordering::SeqCst), 1);
    }

    pub(crate) struct TestIo {
        pub(crate) arm: carrick_hal::ArmCell,
        pub(crate) image: X86VcpuSnapshot,
    }
    impl sealed::Sealed for TestIo {}
    impl CarrierCpuIo for TestIo {}
    impl carrick_hal::CarrierCpu for TestIo {
        type Image = X86VcpuSnapshot;
        type Reg = X86Reg;
        type SysReg = X86SysReg;
        type Watchdog = UnusedWatchdog;
        type Exit = VcpuExit;
        type Kick = NoopKick;
        fn for_current_thread_kick() -> Self::Kick {
            NoopKick
        }
        fn read_image(&self) -> Result<X86VcpuSnapshot, TrapError> {
            Ok(self.image.clone())
        }
        fn write_image(&mut self, image: &X86VcpuSnapshot) -> Result<(), TrapError> {
            self.image = image.clone();
            Ok(())
        }
        fn arm_cell(&self) -> &carrick_hal::ArmCell {
            &self.arm
        }
        fn run(
            &mut self,
            _: carrick_hal::ArmedEntry<'_, Self::Kick>,
        ) -> Result<VcpuExit, TrapError> {
            self.image.gprs[0] = 0xabc;
            Ok(VcpuExit::IoOut {
                port: carrick_x86::cpl0_entry::FORWARD_PORT,
                data: vec![0],
            })
        }
        fn complete_pending_io(&mut self) -> Result<(), TrapError> {
            Ok(())
        }

        fn arm_run_kick(
            &mut self,
            _: &Self::Kick,
            _: carrick_hal::KickCustody,
        ) -> Result<(), TrapError> {
            // Every entry is armed; the test double has no kick to publish.
            Ok(())
        }

        fn disarm_run_kick(_: &Self::Kick, _: carrick_hal::KickCustody) {}

        fn physical_slot(&self) -> Option<carrick_guest_arch::CpuId> {
            None
        }

        fn get_reg(&self, reg: X86Reg) -> Result<u64, TrapError> {
            match reg {
                X86Reg::Cr3 => Ok(self.image.cr3),
                X86Reg::Rip => Ok(self.image.rip),
                X86Reg::Rsp => Ok(self.image.rsp),
                X86Reg::Rax => Ok(self.image.gprs[X86Reg::Rax as usize]),
                X86Reg::Rdi => Ok(self.image.gprs[X86Reg::Rdi as usize]),
                _ => Err(boundary_error("unused test GPR")),
            }
        }

        fn read_sys_reg(&self, _: X86SysReg) -> Result<u64, TrapError> {
            Err(boundary_error("unused test system register"))
        }

        fn write_sys_reg(&mut self, _: X86SysReg, _: u64) -> Result<(), TrapError> {
            Err(boundary_error("unused test system register"))
        }
    }
    pub(crate) fn context_with_root(tag: u64, root: RootGpa) -> X86ArchContext {
        let nz = |v| NonZeroU64::new(v).unwrap();
        let binding = GuestArchBinding::x86(
            TaskIdentity {
                carrier: CarrierGeneration::new(nz(1)),
                task: TaskSerial::new(nz(tag)),
                execution: ExecutionGeneration::new(nz(tag + 10)),
            },
            AddressContext {
                root,
                mm: MmGeneration::new(nz(tag + 20)),
                generation: ContextGeneration::new(nz(tag + 30)),
            },
        );
        let mut resume = [0u8; X86_TASK_RESUME_PAYLOAD_LEN];
        // All pending-PC/syscall/SYSRET/fork flags are exercised, not just GPRs.
        for (slot, value) in [
            15,
            tag << 16,
            39,
            172,
            tag << 20,
            0x202,
            0,
            X86_TASK_RESUME_MAGIC,
        ]
        .into_iter()
        .enumerate()
        {
            resume[slot * 8..slot * 8 + 8].copy_from_slice(&value.to_le_bytes());
        }
        let mut gprs = [tag; 16];
        gprs[7] = tag << 24;
        let state = X86TaskCpuStateV1::new(
            gprs,
            tag << 16,
            0x202,
            gprs[7],
            0x8000_0031,
            root.address().raw(),
            0x40620,
            0xd01,
            tag << 28,
            tag << 32,
            binding.context().mm.raw().get(),
            binding.context().generation.raw().get(),
            vec![tag as u8; carrick_x86::XSAVE_LEN],
            resume.to_vec(),
        )
        .unwrap();
        X86ArchContext::new(binding, state).unwrap()
    }
    fn context(tag: u64) -> X86ArchContext {
        let root = RootGpa::page_aligned(FrameGpa::new(tag << 12)).unwrap();
        context_with_root(tag, root)
    }

    #[test]
    fn two_task_contexts_preserve_registers_tls_xsave_and_resume() {
        let a = context(2);
        let b = context(3);
        let mut cpu = CarrierCpu::new(TestIo {
            arm: carrick_hal::ArmCell::new(),
            image: context(1).hardware_image(),
        })
        .unwrap();
        cpu.load(a.clone()).unwrap();
        let saved_a = cpu.save_and_detach(a.binding().task()).unwrap();
        assert_eq!(saved_a.state(), a.state());
        cpu.audit_idle().unwrap();
        cpu.load(b.clone()).unwrap();
        let saved_b = cpu.save_and_detach(b.binding().task()).unwrap();
        assert_eq!(saved_b.state(), b.state());
        assert_ne!(saved_a.state().cr3(), saved_b.state().cr3());
        assert_ne!(saved_a.state().fs_base(), saved_b.state().fs_base());
        assert_ne!(saved_a.state().gs_base(), saved_b.state().gs_base());
        assert_ne!(saved_a.state().xsave(), saved_b.state().xsave());
        cpu.load(saved_a).unwrap();
        assert_eq!(
            cpu.save_and_detach(a.binding().task()).unwrap().state(),
            a.state()
        );
        cpu.audit_idle().unwrap();
    }
    #[test]
    fn run_returns_typed_trap_with_stopped_complete_task_image() {
        let a = context(2);
        let mut cpu = CarrierCpu::new(TestIo {
            arm: carrick_hal::ArmCell::new(),
            image: context(1).hardware_image(),
        })
        .unwrap();
        cpu.load(a.clone()).unwrap();
        let stopped = run_armed(&mut cpu, a.binding().task()).unwrap();
        assert_eq!(stopped.exit, CarrierRunExit::SyscallTrap);
        assert_eq!(stopped.state.as_ref().unwrap().binding(), a.binding());
        assert_eq!(stopped.state.as_ref().unwrap().state().gprs()[0], 0xabc);
        assert_eq!(
            stopped.state.as_ref().unwrap().state().xsave(),
            a.state().xsave()
        );
        assert!(cpu.audit_idle().is_err());
        let detached = cpu.save_and_detach(a.binding().task()).unwrap();
        assert_eq!(detached.state().gprs()[0], 0xabc);
        cpu.audit_idle().unwrap();
    }
    struct ChildRetireIo {
        arm: carrick_hal::ArmCell,
        image: X86VcpuSnapshot,
        child_image: X86VcpuSnapshot,
        port: u16,
    }
    impl sealed::Sealed for ChildRetireIo {}
    impl CarrierCpuIo for ChildRetireIo {}
    impl carrick_hal::CarrierCpu for ChildRetireIo {
        type Image = X86VcpuSnapshot;
        type Reg = X86Reg;
        type SysReg = X86SysReg;
        type Watchdog = UnusedWatchdog;
        type Exit = VcpuExit;
        type Kick = NoopKick;
        fn for_current_thread_kick() -> Self::Kick {
            NoopKick
        }
        fn read_image(&self) -> Result<X86VcpuSnapshot, TrapError> {
            Ok(self.image.clone())
        }
        fn write_image(&mut self, image: &X86VcpuSnapshot) -> Result<(), TrapError> {
            self.image = image.clone();
            Ok(())
        }
        fn arm_cell(&self) -> &carrick_hal::ArmCell {
            &self.arm
        }
        fn run(
            &mut self,
            _: carrick_hal::ArmedEntry<'_, Self::Kick>,
        ) -> Result<VcpuExit, TrapError> {
            self.image = self.child_image.clone();
            if self.port == 0 {
                return Ok(VcpuExit::Kicked);
            }
            let data = if self.port == carrick_x86::cpl0_entry::FORWARD_PORT {
                vec![0]
            } else {
                vec![0, 0, 0, 0]
            };
            Ok(VcpuExit::IoOut {
                port: self.port,
                data,
            })
        }
        fn complete_pending_io(&mut self) -> Result<(), TrapError> {
            Ok(())
        }

        fn arm_run_kick(
            &mut self,
            _: &Self::Kick,
            _: carrick_hal::KickCustody,
        ) -> Result<(), TrapError> {
            // Every entry is armed; the test double has no kick to publish.
            Ok(())
        }

        fn disarm_run_kick(_: &Self::Kick, _: carrick_hal::KickCustody) {}

        fn physical_slot(&self) -> Option<carrick_guest_arch::CpuId> {
            None
        }

        fn get_reg(&self, reg: X86Reg) -> Result<u64, TrapError> {
            match reg {
                X86Reg::Cr3 => Ok(self.image.cr3),
                X86Reg::Rip => Ok(self.image.rip),
                X86Reg::Rsp => Ok(self.image.rsp),
                _ => Err(boundary_error("unused test GPR")),
            }
        }

        fn read_sys_reg(&self, _: X86SysReg) -> Result<u64, TrapError> {
            Err(boundary_error("unused test system register"))
        }

        fn write_sys_reg(&mut self, _: X86SysReg, _: u64) -> Result<(), TrapError> {
            Err(boundary_error("unused test system register"))
        }
    }
    #[test]
    fn kicked_child_on_root_executor_keeps_its_issued_root() {
        let root = context(1);
        let child = context(2);
        let mut cpu = CarrierCpu::new(ChildRetireIo {
            arm: carrick_hal::ArmCell::new(),
            image: root.hardware_image(),
            child_image: child.hardware_image(),
            port: 0,
        })
        .unwrap();
        cpu.load(root.clone()).unwrap();
        cpu.register_child_binding(child.binding()).unwrap();
        let stopped = run_armed(&mut cpu, root.binding().task()).unwrap();
        assert_eq!(stopped.exit, CarrierRunExit::Kick);
        assert!(stopped.state.is_none(), "a kick captures no snapshot");
        let detached = cpu
            .save_and_detach(root.binding().task())
            .expect("a kicked child keeps its issued binding during detach");
        assert_eq!(detached.binding(), child.binding());
        cpu.audit_idle().expect("detached CPU is neutral");
    }

    /// A fixture's kick entry is a real guest entry (#4048): it publishes
    /// its own stop, later than any stop before it, so a receipt held across
    /// it is stale. A load alone publishes no stop.
    #[test]
    fn fixture_kick_entry_publishes_its_own_stop() {
        use carrick_hal::carrier::stop::IssueRefusal;
        let root = context(1);
        let mut cpu = CarrierCpu::new(ChildRetireIo {
            arm: carrick_hal::ArmCell::new(),
            image: root.hardware_image(),
            child_image: root.hardware_image(),
            port: 0,
        })
        .unwrap();
        let task = root.binding().task();
        cpu.load(root).unwrap();
        assert_eq!(cpu.stops.issuable(), Err(IssueRefusal::NotStopped));
        assert_eq!(
            cpu.fixture_run_until_kick(task).unwrap(),
            CarrierRunExit::Kick
        );
        let first = cpu.stops.issuable().expect("the kick entry's stop");
        assert_eq!(
            cpu.fixture_run_until_kick(task).unwrap(),
            CarrierRunExit::Kick
        );
        let second = cpu.stops.issuable().expect("the second entry's stop");
        assert!(second > first, "each entry publishes a later stop");
    }

    /// #2962: CPL0 still stands on a child's root after the host served that
    /// child's retire crossing and dropped its binding. A kick there is not
    /// a crossing and needs no root: it keeps loaded custody with no
    /// snapshot, where attributing it refused the unregistered CR3 and
    /// poisoned the carrier.
    #[test]
    fn kick_on_a_retired_childs_root_keeps_loaded_custody() {
        let root = context(1);
        let retired = context(2);
        let mut cpu = CarrierCpu::new(ChildRetireIo {
            arm: carrick_hal::ArmCell::new(),
            image: root.hardware_image(),
            child_image: retired.hardware_image(),
            port: 0,
        })
        .unwrap();
        cpu.load(root.clone()).unwrap();
        let stopped = run_armed(&mut cpu, root.binding().task())
            .expect("a kick on an unregistered root is not refused");
        assert_eq!(stopped.exit, CarrierRunExit::Kick);
        assert!(stopped.state.is_none());
        assert!(
            !cpu.can_save_loaded(root.binding().task()).unwrap(),
            "the retiring child's root is not the loaded root's saveable image"
        );
        cpu.reset_for_shutdown(root.binding().task())
            .expect("the kicked CPU still holds loaded custody");
        cpu.audit_idle().expect("shutdown-reset CPU is neutral");
    }
    #[test]
    fn child_owner_grant_on_root_executor_is_a_physical_boundary() {
        let root = context(1);
        let child = context(2);
        let mut cpu = CarrierCpu::new(ChildRetireIo {
            arm: carrick_hal::ArmCell::new(),
            image: root.hardware_image(),
            child_image: child.hardware_image(),
            port: carrick_x86::cpl0_entry::OWNER_GRANT_PORT,
        })
        .unwrap();
        cpu.load(root.clone()).unwrap();
        cpu.register_child_binding(child.binding()).unwrap();
        // CPL0 may schedule the child without a host task handoff. This is
        // physical service, not a trap belonging to the executor's root MM.
        let stopped = run_armed(&mut cpu, root.binding().task()).unwrap();
        assert_eq!(stopped.state.as_ref().unwrap().binding(), child.binding());
        assert_eq!(
            stopped.state.as_ref().unwrap().state().cr3(),
            child.binding().context().root.address().raw()
        );
    }

    #[test]
    fn maintenance_root_work_crossing_does_not_require_a_task_root() {
        let root = context(1);
        let maintenance = context(2);
        let mut cpu = CarrierCpu::new(ChildRetireIo {
            arm: carrick_hal::ArmCell::new(),
            image: root.hardware_image(),
            child_image: maintenance.hardware_image(),
            port: carrick_x86::cpl0_entry::WORK_PORT,
        })
        .unwrap();
        cpu.maintenance_root = Some(maintenance.binding().context().root);
        cpu.load(root.clone()).unwrap();
        let stopped = run_armed(&mut cpu, root.binding().task()).unwrap();
        assert!(stopped.state.is_none());
        assert_eq!(
            stopped.exit,
            CarrierRunExit::PhysicalDoorbell {
                port: carrick_x86::cpl0_entry::WORK_PORT,
                data: vec![0, 0, 0, 0],
            }
        );
    }

    #[test]
    fn maintenance_root_run_failure_does_not_require_a_task_root() {
        let root = context(1);
        let maintenance = context(2);
        let mut cpu = CarrierCpu::new(ChildRetireIo {
            arm: carrick_hal::ArmCell::new(),
            image: root.hardware_image(),
            child_image: maintenance.hardware_image(),
            port: carrick_core_abi::NATIVE_RUN_FAILURE_PORT,
        })
        .unwrap();
        cpu.maintenance_root = Some(maintenance.binding().context().root);
        cpu.load(root.clone()).unwrap();
        let stopped = run_armed(&mut cpu, root.binding().task()).unwrap();
        assert!(stopped.state.is_none());
        assert_eq!(
            stopped.exit,
            CarrierRunExit::PhysicalDoorbell {
                port: carrick_core_abi::NATIVE_RUN_FAILURE_PORT,
                data: vec![0, 0, 0, 0],
            }
        );
    }

    #[test]
    fn maintenance_root_kick_does_not_poison_or_require_a_task_root() {
        let root = context(1);
        let mut maintenance_image = context(2).hardware_image();
        maintenance_image.rip = 0xffff_ffff_8010_8539;
        let maintenance_root = RootGpa::page_aligned(FrameGpa::new(maintenance_image.cr3)).unwrap();
        let mut cpu = CarrierCpu::new(ChildRetireIo {
            arm: carrick_hal::ArmCell::new(),
            image: root.hardware_image(),
            child_image: maintenance_image,
            port: 0,
        })
        .unwrap();
        cpu.maintenance_root = Some(maintenance_root);
        cpu.load(root.clone()).unwrap();
        let stopped = run_armed(&mut cpu, root.binding().task()).unwrap();
        assert!(stopped.state.is_none());
        assert_eq!(stopped.exit, CarrierRunExit::Kick);
        assert!(
            !cpu.can_save_loaded(root.binding().task()).unwrap(),
            "maintenance_root state must not claim a saveable user root snapshot"
        );
        cpu.reset_for_shutdown(root.binding().task())
            .expect("shutdown reset from maintenance_root restores neutral idle custody");
        cpu.audit_idle().expect("shutdown-reset CPU is neutral");
    }

    #[test]
    fn maintenance_root_cannot_authenticate_other_physical_crossings() {
        let root = context(1);
        let maintenance = context(2);
        let mut cpu = CarrierCpu::new(ChildRetireIo {
            arm: carrick_hal::ArmCell::new(),
            image: root.hardware_image(),
            child_image: maintenance.hardware_image(),
            port: carrick_x86::cpl0_entry::OWNER_GRANT_PORT,
        })
        .unwrap();
        cpu.maintenance_root = Some(maintenance.binding().context().root);
        cpu.load(root.clone()).unwrap();
        assert!(
            run_armed(&mut cpu, root.binding().task())
                .unwrap_err()
                .to_string()
                .contains("unregistered physical crossing CR3")
        );
    }

    #[test]
    fn unregistered_owner_grant_root_is_not_an_execution_authority() {
        let root = context(1);
        let child = context(2);
        let mut cpu = CarrierCpu::new(ChildRetireIo {
            arm: carrick_hal::ArmCell::new(),
            image: root.hardware_image(),
            child_image: child.hardware_image(),
            port: carrick_x86::cpl0_entry::OWNER_GRANT_PORT,
        })
        .unwrap();
        cpu.load(root.clone()).unwrap();
        assert!(
            run_armed(&mut cpu, root.binding().task())
                .unwrap_err()
                .to_string()
                .contains("unregistered physical crossing CR3")
        );
    }

    #[test]
    fn child_retiring_on_vcpu_loaded_with_root_succeeds() {
        let root = context(1);
        let child = context(2);
        let child_root = child.binding().context().root;
        let mut cpu = CarrierCpu::new(ChildRetireIo {
            arm: carrick_hal::ArmCell::new(),
            image: context(1).hardware_image(),
            child_image: child.hardware_image(),
            port: carrick_el1_abi::NATIVE_CHILD_RETIRE_PORT,
        })
        .unwrap();
        cpu.load(root.clone()).unwrap();
        cpu.register_child_binding(child.binding()).unwrap();
        let stopped = run_armed(&mut cpu, root.binding().task()).unwrap();
        assert_eq!(
            stopped.exit,
            CarrierRunExit::PhysicalDoorbell {
                port: carrick_el1_abi::NATIVE_CHILD_RETIRE_PORT,
                data: vec![0, 0, 0, 0],
            }
        );
        assert_eq!(stopped.state.as_ref().unwrap().binding(), child.binding());
        assert_eq!(
            stopped.state.as_ref().unwrap().state().cr3(),
            child_root.address().raw()
        );
    }
    #[test]
    fn unregistered_child_retire_cr3_refuses_with_typed_error() {
        let root = context(1);
        let unregistered_child = context(2);
        let mut cpu = CarrierCpu::new(ChildRetireIo {
            arm: carrick_hal::ArmCell::new(),
            image: context(1).hardware_image(),
            child_image: unregistered_child.hardware_image(),
            port: carrick_el1_abi::NATIVE_CHILD_RETIRE_PORT,
        })
        .unwrap();
        // Do NOT register unregistered_child
        cpu.load(root.clone()).unwrap();
        let err = run_armed(&mut cpu, root.binding().task()).unwrap_err();
        assert!(
            err.to_string().contains("unregistered child retire CR3"),
            "unexpected error: {err:?}"
        );
        assert!(matches!(cpu.custody, Custody::Poisoned));
    }
    #[test]
    fn idle_root_binding_resolves_only_after_the_worker_binds_it() {
        let root = context(2);
        let root_gpa = root.binding().context().root;
        let mut cpu = CarrierCpu::new(TestIo {
            arm: carrick_hal::ArmCell::new(),
            image: context(1).hardware_image(),
        })
        .unwrap();
        let err = cpu.registered_task_binding(root_gpa).unwrap_err();
        assert!(
            err.to_string().contains("unregistered forward CR3"),
            "{err:?}"
        );
        cpu.bind_root(CarrierRootBinding::issued(root.binding()));
        assert_eq!(
            cpu.registered_task_binding(root_gpa).unwrap(),
            root.binding()
        );
    }
    /// #2142: a root `execve` moves the loaded CPU's custody and the
    /// carrier's one root binding to the successor, so the other CPU's idle
    /// peer authenticates the successor's root and refuses the predecessor's.
    #[test]
    fn root_exec_retarget_moves_loaded_custody_and_every_cpu_root_binding() {
        let nz = |v| NonZeroU64::new(v).unwrap();
        let root = context(2);
        let predecessor = root.binding();
        let successor_root = RootGpa::page_aligned(FrameGpa::new(0x9000)).unwrap();
        let successor = GuestArchBinding::x86(
            predecessor.task(),
            AddressContext {
                root: successor_root,
                mm: MmGeneration::new(nz(99)),
                generation: ContextGeneration::new(nz(98)),
            },
        );
        let shared = CarrierRootBinding::issued(predecessor);
        let mut loaded = CarrierCpu::new(TestIo {
            arm: carrick_hal::ArmCell::new(),
            image: context(1).hardware_image(),
        })
        .unwrap();
        let mut peer = CarrierCpu::new(TestIo {
            arm: carrick_hal::ArmCell::new(),
            image: context(1).hardware_image(),
        })
        .unwrap();
        loaded.bind_root(shared.clone());
        peer.bind_root(shared.clone());
        assert!(
            loaded.retarget_loaded_exec(predecessor, successor).is_err(),
            "an unloaded CPU has no predecessor to retarget"
        );
        loaded.load(root.clone()).unwrap();
        assert!(
            loaded
                .retarget_loaded_exec(context(3).binding(), successor)
                .is_err(),
            "a binding other than the loaded predecessor is stale"
        );
        assert!(
            loaded
                .retarget_loaded_exec(predecessor, context(3).binding())
                .is_err(),
            "exec keeps the task"
        );
        assert_eq!(shared.get().unwrap(), Some(predecessor));

        loaded.retarget_loaded_exec(predecessor, successor).unwrap();
        assert_eq!(shared.get().unwrap(), Some(successor));
        assert!(matches!(
            loaded.custody,
            Custody::Loaded { binding, .. } if binding == successor
        ));
        assert_eq!(
            peer.registered_task_binding(successor_root).unwrap(),
            successor
        );
        assert!(
            peer.registered_task_binding(predecessor.context().root)
                .is_err(),
            "the predecessor root no longer authenticates a forward"
        );
        assert!(
            loaded.retarget_loaded_exec(predecessor, successor).is_err(),
            "a retired predecessor cannot retarget again"
        );
    }
    /// #2142: a settled root exec refuses guest entry on its CPU until the
    /// executor moves the root's custody to that exact successor; a
    /// retarget to another MM is refused and keeps the gate shut.
    #[test]
    fn root_exec_settlement_refuses_guest_entry_until_its_retarget() {
        let nz = |v| NonZeroU64::new(v).unwrap();
        let root = context(2);
        let predecessor = root.binding();
        let successor_context = AddressContext {
            root: RootGpa::page_aligned(FrameGpa::new(0x9000)).unwrap(),
            mm: MmGeneration::new(nz(99)),
            generation: ContextGeneration::new(nz(98)),
        };
        let successor = GuestArchBinding::x86(predecessor.task(), successor_context);
        let mut cpu = CarrierCpu::new(TestIo {
            arm: carrick_hal::ArmCell::new(),
            image: context(1).hardware_image(),
        })
        .unwrap();
        cpu.bind_root(CarrierRootBinding::issued(predecessor));
        assert!(
            cpu.begin_root_exec_settlement(successor_context).is_err(),
            "only the loaded root settles an exec"
        );
        cpu.load(root.clone()).unwrap();
        let state = cpu.begin_root_exec_settlement(successor_context).unwrap();
        assert_eq!(
            (state.mm_generation(), state.asid_generation()),
            (99, 98),
            "the successor's first state names its MM and root generation"
        );
        assert!(
            cpu.begin_root_exec_settlement(successor_context).is_err(),
            "one root exec settles at a time"
        );
        assert!(
            run_armed(&mut cpu, predecessor.task()).is_err(),
            "guest entry waits for the settlement's consumer"
        );
        let elsewhere = GuestArchBinding::x86(
            predecessor.task(),
            AddressContext {
                mm: MmGeneration::new(nz(97)),
                ..successor_context
            },
        );
        assert!(
            cpu.retarget_loaded_exec(predecessor, elsewhere).is_err(),
            "the retarget must name the settled successor"
        );
        assert!(run_armed(&mut cpu, predecessor.task()).is_err());
        cpu.retarget_loaded_exec(predecessor, successor).unwrap();
        assert!(cpu.root_exec_settling.is_none());
    }
    #[test]
    fn unregistered_forward_cr3_refuses_with_typed_error() {
        let root = context(1);
        let unregistered_child = context(2);
        let mut cpu = CarrierCpu::new(ChildRetireIo {
            arm: carrick_hal::ArmCell::new(),
            image: context(1).hardware_image(),
            child_image: unregistered_child.hardware_image(),
            port: carrick_x86::cpl0_entry::FORWARD_PORT,
        })
        .unwrap();
        cpu.load(root.clone()).unwrap();
        let err = run_armed(&mut cpu, root.binding().task()).unwrap_err();
        assert!(
            err.to_string().contains("unregistered forward CR3"),
            "unexpected error: {err:?}"
        );
        assert!(matches!(cpu.custody, Custody::Poisoned));
    }
    #[test]
    fn retired_child_root_reuse_rejects_stale_binding() {
        let root = context(1);
        let child1 = context(2);
        let child1_root = child1.binding().context().root;
        let mut cpu = CarrierCpu::new(ChildRetireIo {
            arm: carrick_hal::ArmCell::new(),
            image: context(1).hardware_image(),
            child_image: child1.hardware_image(),
            port: carrick_el1_abi::NATIVE_CHILD_RETIRE_PORT,
        })
        .unwrap();
        cpu.load(root.clone()).unwrap();
        cpu.register_child_binding(child1.binding()).unwrap();
        let stopped = run_armed(&mut cpu, root.binding().task()).unwrap();
        assert_eq!(stopped.state.as_ref().unwrap().binding(), child1.binding());

        // Unregister retired child1
        let unregistered = cpu.unregister_child_binding(child1_root).unwrap();
        assert_eq!(unregistered, Some(child1.binding()));

        // Subsequent retire with child1's root must be refused as unregistered
        let err = run_armed(&mut cpu, root.binding().task()).unwrap_err();
        assert!(
            err.to_string().contains("unregistered child retire CR3"),
            "unexpected error: {err:?}"
        );

        // Register child2 reusing child1_root with distinct task identity
        let child2 = context_with_root(3, child1_root);
        let mut cpu2 = CarrierCpu::new(ChildRetireIo {
            arm: carrick_hal::ArmCell::new(),
            image: context(1).hardware_image(),
            child_image: child2.hardware_image(),
            port: carrick_el1_abi::NATIVE_CHILD_RETIRE_PORT,
        })
        .unwrap();
        cpu2.load(root.clone()).unwrap();
        cpu2.register_child_binding(child2.binding()).unwrap();
        let stopped = run_armed(&mut cpu2, root.binding().task()).unwrap();
        assert_eq!(stopped.state.as_ref().unwrap().binding(), child2.binding());
        assert_ne!(stopped.state.as_ref().unwrap().binding(), child1.binding());
    }
    #[test]
    fn child_entry_key_survives_peer_registration_and_retires_with_root() {
        let bindings = CarrierChildBindings::default();
        let child = context(2).binding();
        let root = child.context().root;
        let issued = carrick_el1_abi::EntryTaskKey::from_raw(21_954);
        let mut owner = CarrierCpu::new_with_children(
            TestIo {
                arm: carrick_hal::ArmCell::new(),
                image: context(1).hardware_image(),
            },
            bindings.clone(),
        )
        .unwrap();
        let peer = CarrierCpu::new_with_children(
            TestIo {
                arm: carrick_hal::ArmCell::new(),
                image: context(1).hardware_image(),
            },
            bindings.clone(),
        )
        .unwrap();
        owner
            .register_child_binding_with_entry_task(child, issued)
            .unwrap();
        assert_eq!(
            peer.registered_child_entry_task(root).unwrap(),
            Some(issued)
        );
        let successor = context(3).binding();
        let successor_root = successor.context().root;
        bindings
            .rebind_successor(successor, Some(child.context()), false)
            .unwrap();
        // #3249: the predecessor's root keeps its binding until its release
        // proves it absent from every CPU; a sibling may still stand on it.
        assert_eq!(
            peer.registered_child_entry_task(root).unwrap(),
            Some(issued),
            "exec predecessor's binding outlives the rebind"
        );
        let absent = |binding: GuestArchBinding| {
            carrick_hal::fork_stock::SlotAbsence::scan(
                carrick_el1_abi::ReservationMm::new(binding.context().mm.raw().get())
                    .expect("child MM"),
                [],
            )
            .expect("absence")
        };
        // A foreign MM's absence names this root: refused, nothing retires.
        assert!(bindings.retire_absent(root, &absent(successor)).is_err());
        assert_eq!(
            peer.registered_child_entry_task(root).unwrap(),
            Some(issued)
        );
        assert_eq!(
            bindings.retire_absent(root, &absent(child)).unwrap(),
            Some(child)
        );
        assert_eq!(peer.registered_child_entry_task(root).unwrap(), None);
        // Retiring an unregistered root retires nothing.
        assert_eq!(bindings.retire_absent(root, &absent(child)).unwrap(), None);
        assert_eq!(
            peer.registered_child_entry_task(successor_root).unwrap(),
            Some(issued),
            "exec successor retains the predecessor's issued key"
        );
        assert!(
            bindings
                .rebind_successor(context(4).binding(), None, false)
                .is_err()
        );
        owner.unregister_child_binding(successor_root).unwrap();
    }

    /// #3749 P0-3: an exec successor takes its predecessor's issued entry
    /// key only from the predecessor's own MM, onto a root no other binding
    /// names. Each refusal registers nothing and leaves every binding as it
    /// was: a foreign MM on the predecessor's root, a predecessor whose
    /// binding already retired on its absence proof (or an unknown root),
    /// and a successor root that already names another binding.
    #[test]
    fn exec_rebind_refuses_foreign_retired_and_colliding_roots_unchanged() {
        let bindings = CarrierChildBindings::default();
        let mut owner = CarrierCpu::new_with_children(
            TestIo {
                arm: carrick_hal::ArmCell::new(),
                image: context(1).hardware_image(),
            },
            bindings.clone(),
        )
        .unwrap();
        let predecessor = context(2).binding();
        let predecessor_root = predecessor.context().root;
        let issued = carrick_el1_abi::EntryTaskKey::from_raw(0x7a5c_31e9);
        owner
            .register_child_binding_with_entry_task(predecessor, issued)
            .unwrap();
        let successor = context(3).binding();
        let successor_root = successor.context().root;
        let unchanged = |bindings: &CarrierChildBindings| {
            assert_eq!(bindings.get(predecessor_root).unwrap(), Some(predecessor));
            assert_eq!(bindings.entry_task(predecessor_root).unwrap(), Some(issued));
        };

        // A foreign MM's context on the predecessor's root: refused.
        let foreign = context_with_root(5, predecessor_root).binding().context();
        assert_ne!(foreign.mm, predecessor.context().mm);
        let refused = bindings
            .rebind_successor(successor, Some(foreign), false)
            .unwrap_err()
            .to_string();
        assert!(refused.contains("another MM's child binding"), "{refused}");
        assert_eq!(bindings.get(successor_root).unwrap(), None);
        unchanged(&bindings);

        // The successor's root already names another binding: refused.
        let squatter = context_with_root(6, successor_root).binding();
        owner.register_child_binding(squatter).unwrap();
        let refused = bindings
            .rebind_successor(successor, Some(predecessor.context()), false)
            .unwrap_err()
            .to_string();
        assert!(refused.contains("already has another binding"), "{refused}");
        assert_eq!(bindings.get(successor_root).unwrap(), Some(squatter));
        assert_eq!(bindings.entry_task(successor_root).unwrap(), None);
        unchanged(&bindings);
        owner.unregister_child_binding(successor_root).unwrap();

        // The predecessor retired on its absence proof: no key to carry.
        let absence = carrick_hal::fork_stock::SlotAbsence::scan(
            carrick_el1_abi::ReservationMm::new(predecessor.context().mm.raw().get())
                .expect("child MM"),
            [],
        )
        .expect("absence");
        assert_eq!(
            bindings.retire_absent(predecessor_root, &absence).unwrap(),
            Some(predecessor)
        );
        let refused = bindings
            .rebind_successor(successor, Some(predecessor.context()), false)
            .unwrap_err()
            .to_string();
        assert!(refused.contains("no issued entry key"), "{refused}");
        assert_eq!(bindings.get(successor_root).unwrap(), None);
        assert_eq!(bindings.get(predecessor_root).unwrap(), None);
    }

    #[test]
    fn save_and_detach_preserves_live_carrier_child_bindings() {
        let root = context(1);
        let child = context(2);
        let mut cpu = CarrierCpu::new(TestIo {
            arm: carrick_hal::ArmCell::new(),
            image: root.hardware_image(),
        })
        .unwrap();
        cpu.load(root.clone()).unwrap();
        cpu.register_child_binding(child.binding()).unwrap();
        assert_eq!(
            cpu.child_bindings
                .get(child.binding().context().root)
                .unwrap(),
            Some(child.binding())
        );
        cpu.save_and_detach(root.binding().task()).unwrap();
        cpu.audit_idle().unwrap();
        assert_eq!(
            cpu.child_bindings
                .get(child.binding().context().root)
                .unwrap(),
            Some(child.binding())
        );
    }

    #[test]
    fn peer_birth_survives_root_executor_detach_and_root_reuse_refuses_collision() {
        let root = context(1);
        let child = context(2);
        let bindings = CarrierChildBindings::default();
        let mut peer = CarrierCpu::new_with_children(
            TestIo {
                arm: carrick_hal::ArmCell::new(),
                image: root.hardware_image(),
            },
            bindings.clone(),
        )
        .unwrap();
        let mut cpu = CarrierCpu::new_with_children(
            ChildRetireIo {
                arm: carrick_hal::ArmCell::new(),
                image: root.hardware_image(),
                child_image: child.hardware_image(),
                port: carrick_x86::cpl0_entry::OWNER_GRANT_PORT,
            },
            bindings,
        )
        .unwrap();
        peer.register_child_binding(child.binding()).unwrap();
        let collision = context_with_root(3, child.binding().context().root);
        assert!(peer.register_child_binding(collision.binding()).is_err());
        cpu.load(root.clone()).unwrap();
        cpu.save_and_detach(root.binding().task()).unwrap();
        cpu.audit_idle().unwrap();
        cpu.load(root.clone()).unwrap();
        let stopped = run_armed(&mut cpu, root.binding().task()).unwrap();
        assert_eq!(stopped.state.as_ref().unwrap().binding(), child.binding());
    }
    #[test]
    fn loaded_fault_doorbell_from_a_registered_child_resolves_its_binding() {
        let root = context(1);
        let child = context(2);
        let mut cpu = CarrierCpu::new(ChildRetireIo {
            arm: carrick_hal::ArmCell::new(),
            image: root.hardware_image(),
            child_image: child.hardware_image(),
            port: carrick_x86::FAULT_DOORBELL_PORT,
        })
        .unwrap();
        cpu.load(root.clone()).unwrap();
        cpu.register_child_binding(child.binding()).unwrap();
        let stopped = run_armed(&mut cpu, root.binding().task()).unwrap();
        assert!(matches!(stopped.exit, CarrierRunExit::FaultDoorbellWord(0)));
        assert_eq!(stopped.state.as_ref().unwrap().binding(), child.binding());
    }

    #[test]
    fn loaded_fault_doorbell_from_an_unregistered_child_root_is_refused() {
        let root = context(1);
        let child = context(2);
        let mut cpu = CarrierCpu::new(ChildRetireIo {
            arm: carrick_hal::ArmCell::new(),
            image: root.hardware_image(),
            child_image: child.hardware_image(),
            port: carrick_x86::FAULT_DOORBELL_PORT,
        })
        .unwrap();
        cpu.load(root.clone()).unwrap();
        let error = run_armed(&mut cpu, root.binding().task()).unwrap_err();
        assert!(error.to_string().contains("unregistered"), "{error}");
        assert!(cpu.audit_idle().is_err(), "refusal poisons custody");
    }

    struct PendingIo {
        arm: carrick_hal::ArmCell,
        image: X86VcpuSnapshot,
        pending: bool,
        completions: Arc<AtomicUsize>,
    }
    impl sealed::Sealed for PendingIo {}
    impl CarrierCpuIo for PendingIo {}
    impl carrick_hal::CarrierCpu for PendingIo {
        type Image = X86VcpuSnapshot;
        type Reg = X86Reg;
        type SysReg = X86SysReg;
        type Watchdog = UnusedWatchdog;
        type Exit = VcpuExit;
        type Kick = NoopKick;
        fn for_current_thread_kick() -> Self::Kick {
            NoopKick
        }
        fn read_image(&self) -> Result<X86VcpuSnapshot, TrapError> {
            Ok(self.image.clone())
        }
        fn write_image(&mut self, image: &X86VcpuSnapshot) -> Result<(), TrapError> {
            if self.pending {
                return Err(boundary_error("pending PIO reached task image restore"));
            }
            self.image = image.clone();
            Ok(())
        }
        fn arm_cell(&self) -> &carrick_hal::ArmCell {
            &self.arm
        }
        fn run(
            &mut self,
            _: carrick_hal::ArmedEntry<'_, Self::Kick>,
        ) -> Result<VcpuExit, TrapError> {
            self.pending = true;
            Ok(VcpuExit::IoOut {
                port: carrick_x86::cpl0_entry::FORWARD_PORT,
                data: vec![0],
            })
        }
        fn complete_pending_io(&mut self) -> Result<(), TrapError> {
            if !self.pending {
                return Err(boundary_error("PIO completion without pending exit"));
            }
            self.pending = false;
            self.image.rip += 2;
            self.completions.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        fn arm_run_kick(
            &mut self,
            _: &Self::Kick,
            _: carrick_hal::KickCustody,
        ) -> Result<(), TrapError> {
            // Every entry is armed; the test double has no kick to publish.
            Ok(())
        }

        fn disarm_run_kick(_: &Self::Kick, _: carrick_hal::KickCustody) {}

        fn physical_slot(&self) -> Option<carrick_guest_arch::CpuId> {
            None
        }

        fn get_reg(&self, reg: X86Reg) -> Result<u64, TrapError> {
            match reg {
                X86Reg::Cr3 => Ok(self.image.cr3),
                X86Reg::Rip => Ok(self.image.rip),
                X86Reg::Rsp => Ok(self.image.rsp),
                _ => Err(boundary_error("unused test GPR")),
            }
        }

        fn read_sys_reg(&self, _: X86SysReg) -> Result<u64, TrapError> {
            Err(boundary_error("unused test system register"))
        }

        fn write_sys_reg(&mut self, _: X86SysReg, _: u64) -> Result<(), TrapError> {
            Err(boundary_error("unused test system register"))
        }
    }
    #[test]
    fn detach_consumes_pending_pio_once_before_a_different_task_loads() {
        let a = context(2);
        let b = context(3);
        let completions = Arc::new(AtomicUsize::new(0));
        let mut cpu = CarrierCpu::new(PendingIo {
            arm: carrick_hal::ArmCell::new(),
            image: context(1).hardware_image(),
            pending: false,
            completions: Arc::clone(&completions),
        })
        .unwrap();
        cpu.load(a.clone()).unwrap();
        let stopped = run_armed(&mut cpu, a.binding().task()).unwrap();
        assert_eq!(
            stopped.state.as_ref().unwrap().state().rip(),
            a.state().rip()
        );
        let saved = cpu.save_and_detach(a.binding().task()).unwrap();
        assert_eq!(saved.state().rip(), a.state().rip() + 2);
        assert_eq!(completions.load(Ordering::SeqCst), 1);
        cpu.load(b.clone()).unwrap();
        cpu.save_and_detach(b.binding().task()).unwrap();
        assert_eq!(completions.load(Ordering::SeqCst), 1);
    }
    #[test]
    fn malformed_forward_doorbell_cannot_become_a_physical_exit() {
        assert!(
            CarrierRunExit::from_raw(VcpuExit::IoOut {
                port: carrick_x86::cpl0_entry::FORWARD_PORT,
                data: vec![0, 0],
            })
            .is_err()
        );
    }
    #[test]
    fn wrong_task_generation_cannot_detach_or_overwrite_a_loaded_cpu() {
        let a = context(2);
        let b = context(3);
        let mut cpu = CarrierCpu::new(TestIo {
            arm: carrick_hal::ArmCell::new(),
            image: context(1).hardware_image(),
        })
        .unwrap();
        cpu.load(a.clone()).unwrap();
        let mut stale = a.binding().task();
        stale.execution = b.binding().task().execution;
        assert!(cpu.save_and_detach(stale).is_err());
        assert!(cpu.load(b).is_err());
        assert!(cpu.audit_idle().is_err());
        assert_eq!(
            cpu.save_and_detach(a.binding().task()).unwrap().state(),
            a.state()
        );
    }

    #[test]
    fn save_captures_live_register_and_vector_changes() {
        let a = context(2);
        let mut cpu = CarrierCpu::new(TestIo {
            arm: carrick_hal::ArmCell::new(),
            image: context(1).hardware_image(),
        })
        .unwrap();
        cpu.load(a.clone()).unwrap();
        cpu.io.image.gprs[0] = 0x1234;
        cpu.io.image.xsave.as_mut().unwrap()[carrick_x86::XSAVE_AVX_OFFSET] = 0xee;
        let saved = cpu.save_and_detach(a.binding().task()).unwrap();
        assert_eq!(saved.state().gprs()[0], 0x1234);
        assert_eq!(saved.state().xsave()[carrick_x86::XSAVE_AVX_OFFSET], 0xee);
        assert_eq!(saved.state().resume_payload(), a.state().resume_payload());
        cpu.audit_idle().unwrap();
    }

    #[test]
    fn stale_mm_root_or_missing_fp_cannot_produce_a_detach_receipt() {
        for break_image in [
            |s: &mut X86VcpuSnapshot| s.cr3 = 0xdead_0000,
            |s: &mut X86VcpuSnapshot| s.xsave = None,
            |s: &mut X86VcpuSnapshot| s.gprs[7] ^= 8,
        ] {
            let a = context(2);
            let mut cpu = CarrierCpu::new(TestIo {
                arm: carrick_hal::ArmCell::new(),
                image: context(1).hardware_image(),
            })
            .unwrap();
            cpu.load(a.clone()).unwrap();
            break_image(&mut cpu.io.image);
            assert!(cpu.save_and_detach(a.binding().task()).is_err());
            assert!(cpu.audit_idle().is_err());
            assert!(cpu.load(context(3)).is_err());
        }
    }

    // Supplementary kernel.el1.task-load-entry / execution-generation custody
    // witness, not the ARM no-maintenance-exit contract. Fail exactly one read
    // so a later refusal proves custody, rather than a permanently broken IO.
    #[derive(Default)]
    struct IoCalls {
        reads: AtomicUsize,
        writes: AtomicUsize,
    }
    impl IoCalls {
        fn assert_budget(&self, reads: usize, writes: usize) {
            assert_eq!(
                (
                    self.reads.load(Ordering::SeqCst),
                    self.writes.load(Ordering::SeqCst)
                ),
                (reads, writes)
            );
        }
    }
    struct ReadFaultIo {
        arm: carrick_hal::ArmCell,
        image: X86VcpuSnapshot,
        calls: Arc<IoCalls>,
        fail_read: usize,
    }
    impl ReadFaultIo {
        fn new(fail_read: usize) -> Self {
            Self {
                arm: carrick_hal::ArmCell::new(),
                image: context(1).hardware_image(),
                calls: Arc::default(),
                fail_read,
            }
        }
    }
    impl sealed::Sealed for ReadFaultIo {}
    impl CarrierCpuIo for ReadFaultIo {}
    impl carrick_hal::CarrierCpu for ReadFaultIo {
        type Image = X86VcpuSnapshot;
        type Reg = X86Reg;
        type SysReg = X86SysReg;
        type Watchdog = UnusedWatchdog;
        type Exit = VcpuExit;
        type Kick = NoopKick;
        fn for_current_thread_kick() -> Self::Kick {
            NoopKick
        }
        fn read_image(&self) -> Result<X86VcpuSnapshot, TrapError> {
            let read = self.calls.reads.fetch_add(1, Ordering::SeqCst) + 1;
            if read == self.fail_read {
                return Err(boundary_error("injected read failure"));
            }
            Ok(self.image.clone())
        }
        fn write_image(&mut self, image: &X86VcpuSnapshot) -> Result<(), TrapError> {
            self.calls.writes.fetch_add(1, Ordering::SeqCst);
            self.image = image.clone();
            Ok(())
        }
        fn arm_cell(&self) -> &carrick_hal::ArmCell {
            &self.arm
        }
        fn run(
            &mut self,
            _: carrick_hal::ArmedEntry<'_, Self::Kick>,
        ) -> Result<VcpuExit, TrapError> {
            Err(boundary_error("read-fault test driver cannot run"))
        }
        fn complete_pending_io(&mut self) -> Result<(), TrapError> {
            Err(boundary_error("read-fault test driver cannot complete IO"))
        }

        fn arm_run_kick(
            &mut self,
            _: &Self::Kick,
            _: carrick_hal::KickCustody,
        ) -> Result<(), TrapError> {
            // Every entry is armed; the test double has no kick to publish.
            Ok(())
        }

        fn disarm_run_kick(_: &Self::Kick, _: carrick_hal::KickCustody) {}

        fn physical_slot(&self) -> Option<carrick_guest_arch::CpuId> {
            None
        }

        fn get_reg(&self, reg: X86Reg) -> Result<u64, TrapError> {
            match reg {
                X86Reg::Cr3 => Ok(self.image.cr3),
                X86Reg::Rip => Ok(self.image.rip),
                X86Reg::Rsp => Ok(self.image.rsp),
                _ => Err(boundary_error("unused test GPR")),
            }
        }

        fn read_sys_reg(&self, _: X86SysReg) -> Result<u64, TrapError> {
            Err(boundary_error("unused test system register"))
        }

        fn write_sys_reg(&mut self, _: X86SysReg, _: u64) -> Result<(), TrapError> {
            Err(boundary_error("unused test system register"))
        }
    }
    fn assert_read_failure<T>(result: Result<T, TrapError>) {
        match result {
            Err(TrapError::Hypervisor(message)) => assert_eq!(message, "injected read failure"),
            _ => panic!("the failed read must refuse to return a CPU or detach receipt"),
        }
    }
    fn read_fault_tasks() -> [X86ArchContext; 2] {
        let a = context(2);
        let b = context(3);
        // Same carrier/task serial, distinct execution and MM generations.
        let binding = GuestArchBinding::x86(
            TaskIdentity {
                task: a.binding().task().task,
                ..b.binding().task()
            },
            b.binding().context(),
        );
        [a, X86ArchContext::new(binding, b.state().clone()).unwrap()]
    }
    fn assert_poisoned_without_io(
        cpu: &mut CarrierCpu<ReadFaultIo>,
        tasks: &[X86ArchContext; 2],
        reads: usize,
        writes: usize,
    ) {
        for task in tasks {
            assert!(
                cpu.load(task.clone()).is_err(),
                "failed transaction must refuse later load reuse"
            );
            cpu.io.calls.assert_budget(reads, writes);
            assert!(
                cpu.save_and_detach(task.binding().task()).is_err(),
                "failed transaction must not manufacture a detach receipt"
            );
            cpu.io.calls.assert_budget(reads, writes);
        }
        assert!(cpu.audit_idle().is_err());
        cpu.io.calls.assert_budget(reads, writes);
    }

    #[test]
    fn initial_capture_read_failure_refuses_cpu_without_writes_or_retries() {
        let io = ReadFaultIo::new(1);
        let calls = Arc::clone(&io.calls);
        assert_read_failure(CarrierCpu::new(io));
        // Construction consists solely of the initial capture.
        calls.assert_budget(1, 0);
    }

    #[test]
    fn idle_read_failure_refuses_before_mutation_and_preserves_reuse() {
        for through_load in [false, true] {
            let mut cpu = CarrierCpu::new(ReadFaultIo::new(2)).unwrap();
            let [a, b] = read_fault_tasks();
            cpu.io.calls.assert_budget(1, 0);
            if through_load {
                assert_read_failure(cpu.load(a.clone()));
            } else {
                assert_read_failure(cpu.audit_idle());
            }
            // Capture + failed idle audit; no task image was installed.
            cpu.io.calls.assert_budget(2, 0);
            assert!(matches!(cpu.custody, Custody::Idle));
            audit_image(&cpu.io.image, cpu.neutral_image()).unwrap();
            // Retry is a new caller operation after a pre-mutation refusal.
            for (turn, expected) in [a, b].into_iter().enumerate() {
                cpu.load(expected.clone()).unwrap();
                cpu.io.calls.assert_budget(4 + 4 * turn, 1 + 2 * turn);
                let saved = cpu.save_and_detach(expected.binding().task()).unwrap();
                assert_eq!(saved.binding(), expected.binding());
                assert_eq!(saved.state(), expected.state());
                cpu.io.calls.assert_budget(6 + 4 * turn, 2 + 2 * turn);
            }
        }
    }

    #[test]
    fn post_load_read_failure_poisoning_blocks_both_task_generations_without_io() {
        let tasks = read_fault_tasks();
        for task in &tasks {
            let mut cpu = CarrierCpu::new(ReadFaultIo::new(3)).unwrap();
            assert_read_failure(cpu.load(task.clone()));
            // Capture + idle audit + failed load readback, one task write.
            cpu.io.calls.assert_budget(3, 1);
            audit_image(&cpu.io.image, &task.hardware_image()).unwrap();
            assert_poisoned_without_io(&mut cpu, &tasks, 3, 1);
        }
    }

    #[test]
    fn pre_detach_read_failure_poisoning_blocks_both_task_generations_without_io() {
        let tasks = read_fault_tasks();
        for task in &tasks {
            let mut cpu = CarrierCpu::new(ReadFaultIo::new(4)).unwrap();
            cpu.load(task.clone()).unwrap();
            cpu.io.calls.assert_budget(3, 1);
            assert_read_failure(cpu.save_and_detach(task.binding().task()));
            // Successful capture/load + failed snapshot; no reset write.
            cpu.io.calls.assert_budget(4, 1);
            audit_image(&cpu.io.image, &task.hardware_image()).unwrap();
            assert_poisoned_without_io(&mut cpu, &tasks, 4, 1);
        }
    }

    #[test]
    fn post_reset_read_failure_neutral_image_cannot_authorize_reuse_or_detach() {
        let tasks = read_fault_tasks();
        for task in &tasks {
            let mut cpu = CarrierCpu::new(ReadFaultIo::new(5)).unwrap();
            cpu.load(task.clone()).unwrap();
            cpu.io.calls.assert_budget(3, 1);
            assert_read_failure(cpu.save_and_detach(task.binding().task()));
            // Capture/load + snapshot + failed reset audit, task + reset writes.
            cpu.io.calls.assert_budget(5, 2);
            audit_image(&cpu.io.image, cpu.neutral_image()).unwrap();
            assert_poisoned_without_io(&mut cpu, &tasks, 5, 2);
        }
    }

    struct FaultIo {
        arm: carrick_hal::ArmCell,
        image: X86VcpuSnapshot,
        writes: usize,
        corrupt_on: usize,
        field: u8,
    }
    impl sealed::Sealed for FaultIo {}
    impl CarrierCpuIo for FaultIo {}
    impl carrick_hal::CarrierCpu for FaultIo {
        type Image = X86VcpuSnapshot;
        type Reg = X86Reg;
        type SysReg = X86SysReg;
        type Watchdog = UnusedWatchdog;
        type Exit = VcpuExit;
        type Kick = NoopKick;
        fn for_current_thread_kick() -> Self::Kick {
            NoopKick
        }
        fn read_image(&self) -> Result<X86VcpuSnapshot, TrapError> {
            Ok(self.image.clone())
        }
        fn write_image(&mut self, image: &X86VcpuSnapshot) -> Result<(), TrapError> {
            self.image = image.clone();
            self.writes += 1;
            if self.writes == self.corrupt_on {
                match self.field {
                    0 => self.image.cr3 ^= 0x1000,
                    1 => self.image.fs_base ^= 8,
                    2 => self.image.gs_base ^= 8,
                    3 => self.image.xsave.as_mut().unwrap()[carrick_x86::XSAVE_AVX_OFFSET] ^= 1,
                    _ => return Err(boundary_error("injected partial restore failure")),
                }
            }
            Ok(())
        }
        fn arm_cell(&self) -> &carrick_hal::ArmCell {
            &self.arm
        }
        fn run(
            &mut self,
            _: carrick_hal::ArmedEntry<'_, Self::Kick>,
        ) -> Result<VcpuExit, TrapError> {
            Err(boundary_error("restore-fault test driver cannot run"))
        }
        fn complete_pending_io(&mut self) -> Result<(), TrapError> {
            Err(boundary_error(
                "restore-fault test driver cannot complete IO",
            ))
        }

        fn arm_run_kick(
            &mut self,
            _: &Self::Kick,
            _: carrick_hal::KickCustody,
        ) -> Result<(), TrapError> {
            // Every entry is armed; the test double has no kick to publish.
            Ok(())
        }

        fn disarm_run_kick(_: &Self::Kick, _: carrick_hal::KickCustody) {}

        fn physical_slot(&self) -> Option<carrick_guest_arch::CpuId> {
            None
        }

        fn get_reg(&self, reg: X86Reg) -> Result<u64, TrapError> {
            match reg {
                X86Reg::Cr3 => Ok(self.image.cr3),
                X86Reg::Rip => Ok(self.image.rip),
                X86Reg::Rsp => Ok(self.image.rsp),
                _ => Err(boundary_error("unused test GPR")),
            }
        }

        fn read_sys_reg(&self, _: X86SysReg) -> Result<u64, TrapError> {
            Err(boundary_error("unused test system register"))
        }

        fn write_sys_reg(&mut self, _: X86SysReg, _: u64) -> Result<(), TrapError> {
            Err(boundary_error("unused test system register"))
        }
    }
    #[test]
    fn root_tls_fp_or_partial_restore_failure_poison_custody() {
        for corrupt_on in [1, 2] {
            for field in 0..5 {
                let a = context(2);
                let mut cpu = CarrierCpu::new(FaultIo {
                    arm: carrick_hal::ArmCell::new(),
                    image: context(1).hardware_image(),
                    writes: 0,
                    corrupt_on,
                    field,
                })
                .unwrap();
                let loaded = cpu.load(a.clone());
                if corrupt_on == 1 {
                    assert!(loaded.is_err());
                } else {
                    loaded.unwrap();
                    assert!(cpu.save_and_detach(a.binding().task()).is_err());
                }
                assert!(cpu.audit_idle().is_err());
                assert!(cpu.load(context(3)).is_err());
                assert!(cpu.save_and_detach(a.binding().task()).is_err());
            }
        }
    }

    #[test]
    fn save_and_detach_refuses_in_flight_event_without_mutating_custody() {
        use std::sync::atomic::AtomicBool;
        struct InFlightIo {
            arm: carrick_hal::ArmCell,
            image: X86VcpuSnapshot,
            in_flight: Arc<AtomicBool>,
            writes: Arc<AtomicUsize>,
        }
        impl sealed::Sealed for InFlightIo {}
        impl CarrierCpuIo for InFlightIo {}
        impl carrick_hal::CarrierCpu for InFlightIo {
            type Image = X86VcpuSnapshot;
            type Reg = X86Reg;
            type SysReg = X86SysReg;
            type Watchdog = UnusedWatchdog;
            type Exit = VcpuExit;
            type Kick = NoopKick;
            fn for_current_thread_kick() -> Self::Kick {
                NoopKick
            }
            fn read_image(&self) -> Result<X86VcpuSnapshot, TrapError> {
                Ok(self.image.clone())
            }
            fn write_image(&mut self, image: &X86VcpuSnapshot) -> Result<(), TrapError> {
                self.writes.fetch_add(1, Ordering::AcqRel);
                self.image = image.clone();
                Ok(())
            }
            fn arm_cell(&self) -> &carrick_hal::ArmCell {
                &self.arm
            }
            fn run(
                &mut self,
                _: carrick_hal::ArmedEntry<'_, Self::Kick>,
            ) -> Result<VcpuExit, TrapError> {
                Err(boundary_error("unused"))
            }
            fn complete_pending_io(&mut self) -> Result<(), TrapError> {
                Ok(())
            }
            fn arm_run_kick(
                &mut self,
                _: &Self::Kick,
                _: carrick_hal::KickCustody,
            ) -> Result<(), TrapError> {
                Ok(())
            }
            fn disarm_run_kick(_: &Self::Kick, _: carrick_hal::KickCustody) {}
            fn physical_slot(&self) -> Option<carrick_guest_arch::CpuId> {
                None
            }
            fn get_reg(&self, reg: X86Reg) -> Result<u64, TrapError> {
                match reg {
                    X86Reg::Cr3 => Ok(self.image.cr3),
                    X86Reg::Rip => Ok(self.image.rip),
                    X86Reg::Rsp => Ok(self.image.rsp),
                    _ => Err(boundary_error("unused")),
                }
            }
            fn read_sys_reg(&self, _: X86SysReg) -> Result<u64, TrapError> {
                Err(boundary_error("unused"))
            }
            fn write_sys_reg(&mut self, _: X86SysReg, _: u64) -> Result<(), TrapError> {
                Err(boundary_error("unused"))
            }
            fn has_in_flight_event(&self) -> Result<bool, TrapError> {
                Ok(self.in_flight.load(Ordering::Acquire))
            }
        }

        let in_flight = Arc::new(AtomicBool::new(false));
        let writes = Arc::new(AtomicUsize::new(0));
        let mut cpu = CarrierCpu::new(InFlightIo {
            arm: carrick_hal::ArmCell::new(),
            image: context(1).hardware_image(),
            in_flight: Arc::clone(&in_flight),
            writes: Arc::clone(&writes),
        })
        .unwrap();
        let a = context(2);
        cpu.load(a.clone()).unwrap();
        let writes_after_load = writes.load(Ordering::Acquire);

        in_flight.store(true, Ordering::Release);
        let refusal = cpu.save_and_detach(a.binding().task());
        assert!(refusal.is_err());
        assert_eq!(
            cpu.loaded_binding(),
            Some(a.binding()),
            "refusal must not poison or release loaded custody"
        );
        assert_eq!(
            writes.load(Ordering::Acquire),
            writes_after_load,
            "refusal must not overwrite hardware image with neutral state"
        );

        in_flight.store(false, Ordering::Release);
        let saved = cpu.save_and_detach(a.binding().task()).unwrap();
        assert_eq!(saved.state(), a.state());
        cpu.audit_idle().unwrap();
    }
}
