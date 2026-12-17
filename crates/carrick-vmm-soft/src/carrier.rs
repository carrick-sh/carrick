//! The stopped soft CPL0 carrier: the shared neutral boot
//! ([`prepare_boot`], [`install_boot_memory`], [`BootCpuState`],
//! [`BootstrapCustody`]) over one [`SoftMachine`], and the soft
//! [`Cpl0BootCarrier`] the shared initial-MM admission
//! ([`carrick_x86_cpl0_host::cpl0_boot::load_guest_mm`]) drives.
//!
//! M1 is single-vCPU (#2397): only physical slot 0 exists.

use std::num::NonZeroU64;
use std::sync::Arc;
#[cfg(any(test, feature = "test-support"))]
use std::sync::Mutex;
#[cfg(any(test, feature = "test-support"))]
use std::sync::atomic::AtomicU64;
use std::sync::atomic::{AtomicBool, Ordering};

use carrick_hal::{PhysicalFrameInventory, TrapError, VcpuExit};
use carrick_softcpu_x86::{
    EmitError, GuestCpuidView, SoftAccessKind, SoftMachine, SoftMachineExit, SoftMemoryFault,
    X86Exception, read_guest_bytes,
};
use carrick_softmmu::PAGE_SIZE_4K;
use carrick_x86::cpl0_entry::{CpuBinding, DIRECT_VA, PublishedApicId, PublishedApicIds};
use carrick_x86::{SegmentDescriptor, SegmentDpl, X86Reg, X86Seg, X86Vcpu};
use carrick_x86_cpl0_host::carrier_cpu::{
    CarrierChildBindings, CarrierCpu, OwnedCpuIo, claim_carrier_cpu_io,
};
use carrick_x86_cpl0_host::cpl0_boot::retained_slots::RetainedCarrierSlots;
use carrick_x86_cpl0_host::cpl0_boot::{
    BINDING_OFFSET, BootCpuState, BootMemory, BootstrapCustody, Cpl0BootCarrier, KernelEntry,
    LAYOUT, META_GPA, PreparedBoot, ProductionCpl0Carrier, ProductionWorkerParts, ROUTES_OFFSET,
    STRIDE, fail, install_boot_memory, prepare_boot, validate_initial_extent_bytes,
};

use crate::backend::{SoftCpuBackend, SoftRunContext};
use crate::cpu::{SoftBootVcpu, SoftCpuView, apply_boot_cpu_state};
use crate::memory::{SoftCarrierMemory, SoftVm};

/// Soft TSC frequency published to the CPUID view and the CPU binding.
pub const SOFT_TSC_HZ: u64 = 2_000_000_000;

/// The clock's progress floor: one tick (half a nanosecond at
/// [`SOFT_TSC_HZ`]) per executed block.
///
/// The counter is `host time.max(floor)`, so the floor's worth must stay
/// below what the cheapest block costs the host, or guest time runs ahead of
/// host time and every host-driven deadline looks late to the guest. It was
/// 100 ns while every block paid a dispatcher round trip of about 265 ns. A
/// block chained inside translated code (#3863) costs a few nanoseconds:
/// with 100 ns a block a spinning guest's clock ran many times faster than
/// the host's, and its five-second watchdogs fired in a fraction of a second
/// (`mounted_static_x86_host_file_reads_into_fresh_maps_beside_a_vfork`,
/// "timeout rounds 06"). A chained block still costs more than one tick: its
/// chain tail alone is a load, an add and a store of the fuel word that the
/// next edge reloads.
pub(crate) const SOFT_TSC_TICKS_PER_BLOCK: NonZeroU64 = NonZeroU64::new(1).unwrap();

/// The CPUID view a soft carrier CPU presents for `apic_id`.
pub fn soft_cpuid_for(apic_id: u8) -> GuestCpuidView {
    GuestCpuidView::x86_64_v3()
        .with_apic_id(apic_id)
        .with_tsc(carrick_x86::TscCrystalRatio::from_hz(SOFT_TSC_HZ))
}

/// The CPUID view for slot 0 of a soft carrier.
pub fn soft_cpuid() -> GuestCpuidView {
    soft_cpuid_for(0)
}

/// Production worker parts over soft CPUs and the soft slot table.
pub type SoftWorkerParts = ProductionWorkerParts<SoftCpuIo, SoftVm>;

/// Soft x86's compiled carrier inputs: one soft core per CPU slot the CPL0
/// image holds.
pub struct SoftX86Carrier;
impl carrick_hal::carrier::CarrierBackend for SoftX86Carrier {
    type Image = carrick_hal::carrier::Cpl0Image;
    const PROFILE: carrick_hal::carrier::CarrierProfile =
        carrick_x86_cpl0_host::cpl0_boot::X86_CPL0_PROFILE;
    /// The soft carrier builds one soft core per CPU the shared topology
    /// selects, up to the image's per-CPU capacity: it adds no limit of its
    /// own.
    fn per_vm_vcpu_max(&self) -> core::num::NonZeroU32 {
        core::num::NonZeroU32::new(carrick_x86::cpl0_entry::CPL0_MAX_CPUS as u32)
            .unwrap_or(core::num::NonZeroU32::MIN)
    }
}
/// The sealed soft carrier CPU I/O the shared custody owns.
pub type SoftCpuIo = OwnedCpuIo<SoftCpuBackend>;

/// The ring image and stopped-carrier shape to boot.
#[derive(Clone)]
pub struct SoftBootImage<'a> {
    pub elf: &'a [u8],
    /// Per-slot CPL3 fixture code mapped at `USER_CODE` (empty: none).
    pub programs: [&'a [u8]; 2],
    /// Production boot: an initial guest-MM extent of this many bytes.
    pub initial_extent_bytes: Option<usize>,
    /// The image is the test-support fixture build.
    pub fixture_image: bool,
    /// The production IPC window authority, as KVM's `boot_production` takes.
    pub ipc: Option<Arc<dyn carrick_el1_abi::IpcWindowBacking>>,
}

/// Why a soft run stopped without a carrier exit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SoftStop {
    /// The soft CPU stopped on an unemulated instruction.
    Unsupported(SoftMachineExit),
    /// Exception delivery escalated past `#DF`.
    TripleFault(X86Exception),
    /// The block budget ran out with no host exit.
    StepBudget { rip: u64 },
    /// Translation or JIT failure inside the soft CPU at instruction `va`.
    Emit { va: u64, detail: String },
    /// The host kicked the run between blocks.
    Kicked,
}

/// What the soft CPU did on its most recent run: the observation the
/// boot probe reports from.
#[derive(Clone, Debug, Default)]
pub struct SoftRunTrace {
    /// Basic blocks retired across every run (the soft CPU does not count
    /// instructions).
    pub blocks: u64,
    /// The last carrier exit, with its `RAX`.
    pub last_exit: Option<(SoftMachineExit, u64)>,
    /// A run that stopped without a carrier exit.
    pub stop: Option<SoftStop>,
    /// Exception deliveries into the ring's fault stubs
    /// (`interrupted rip -> stub rip`).
    pub deliveries: Vec<(u64, u64)>,
    /// Start RIPs of the most recent blocks, oldest first (at most
    /// [`RECENT_BLOCKS`]).
    pub recent: std::collections::VecDeque<u64>,
    /// Launches across every run: each polled the timer and the kick once
    /// and then ran one or more chained blocks (#3644). `blocks / launches`
    /// is the mean chain length.
    pub launches: u64,
}

impl SoftRunTrace {
    /// The `n` block RIPs most frequent in [`Self::recent`], with their
    /// counts, hottest first: where a run that stopped without an exit
    /// was spending its blocks.
    pub fn hot_blocks(&self, n: usize) -> Vec<(u64, usize)> {
        let mut counts = std::collections::BTreeMap::<u64, usize>::new();
        for &rip in &self.recent {
            *counts.entry(rip).or_default() += 1;
        }
        let mut hot: Vec<_> = counts.into_iter().collect();
        hot.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        hot.truncate(n);
        hot
    }
}

/// How many recent block RIPs a [`SoftRunTrace`] keeps.
pub const RECENT_BLOCKS: usize = 512;

/// Observes `(before_cpl, after_cpl, highest_isr_vector)` after each retired
/// soft block so a deterministic witness can inject an inter-CPU claim window
/// across one interrupt without modifying the production CPL0 image.
pub type SoftStepObserver = Box<dyn FnMut(u8, u8, Option<u8>) + Send>;

/// Like [`SoftStepObserver`], but may return a LAPIC vector to inject before
/// the next soft block executes (for deterministic IRQ-boundary witnesses).
pub type SoftStepIrqInjector = Box<dyn FnMut(u8, u8, Option<u8>) -> Option<u8> + Send>;

/// First CPL3 basic block retired on a soft vCPU for a given user stack page
/// (#3746).
///
/// External callers observe recorded entries through [`FirstUserBlockLog`] and
/// cannot forge entries:
/// ```compile_fail,E0451
/// use carrick_vmm_soft::FirstUserBlock;
/// let _ = FirstUserBlock { apic_id: 0, stack_page: 0, first_rip: 0, first_rsp: 0, at_block: 0 };
/// ```
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FirstUserBlock {
    apic_id: u8,
    stack_page: u64,
    first_rip: u64,
    first_rsp: u64,
    at_block: u64,
}

#[cfg(any(test, feature = "test-support"))]
impl FirstUserBlock {
    pub fn apic_id(&self) -> u8 {
        self.apic_id
    }

    pub fn stack_page(&self) -> u64 {
        self.stack_page
    }

    pub fn first_rip(&self) -> u64 {
        self.first_rip
    }

    pub fn first_rsp(&self) -> u64 {
        self.first_rsp
    }

    pub fn at_block(&self) -> u64 {
        self.at_block
    }
}

#[cfg(any(test, feature = "test-support"))]
#[derive(Default)]
struct FirstUserBlockLogInner {
    entries: Mutex<Vec<FirstUserBlock>>,
    cpu_blocks: [AtomicU64; 2],
    cpu_irqs: [AtomicU64; 2],
}

/// Read-only handle to per-vCPU first-user-block placement diagnostics
/// attached to a [`SoftCarrier`] via [`SoftCarrier::record_first_user_blocks`]
/// (#3746).
///
/// External callers cannot construct a log directly:
/// ```compile_fail,E0451
/// use carrick_vmm_soft::FirstUserBlockLog;
/// let _ = FirstUserBlockLog(todo!());
/// ```
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone)]
pub struct FirstUserBlockLog(Arc<FirstUserBlockLogInner>);

#[cfg(any(test, feature = "test-support"))]
impl FirstUserBlockLog {
    /// Recorded `(vCPU, user stack page)` first-block entries in execution
    /// order.
    pub fn snapshot(&self) -> Vec<FirstUserBlock> {
        self.0
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Total soft blocks retired on vCPU `slot` (0 or 1).
    pub fn cpu_blocks(&self, slot: usize) -> u64 {
        self.0
            .cpu_blocks
            .get(slot)
            .map_or(0, |counter| counter.load(Ordering::Acquire))
    }

    /// Changes to the highest active LAPIC ISR vector observed across launches
    /// on vCPU `slot` (0 or 1).
    pub fn cpu_irqs(&self, slot: usize) -> u64 {
        self.0
            .cpu_irqs
            .get(slot)
            .map_or(0, |counter| counter.load(Ordering::Acquire))
    }
}

#[cfg(any(test, feature = "test-support"))]
const MAX_SEEN_USER_STACKS: usize = 8;

/// One soft CPU's block loop: runs its [`SoftMachine`] to the next carrier
/// exit under a block budget and an optional kick, and records the
/// [`SoftRunTrace`]. The stopped carrier and the worker backend share it.
pub struct SoftRunner {
    machine: SoftMachine<SoftCarrierMemory>,
    max_blocks: carrick_softmmu::SoftBlockBudget,
    /// The most blocks one launch chains before it polls again.
    chain_quantum: u64,
    trace: SoftRunTrace,
    step_observer: Option<SoftStepObserver>,
    step_irq_injector: Option<SoftStepIrqInjector>,
    #[cfg(any(test, feature = "test-support"))]
    first_user_blocks: Option<Arc<FirstUserBlockLogInner>>,
    #[cfg(any(test, feature = "test-support"))]
    seen_user_stacks: [u64; MAX_SEEN_USER_STACKS],
    #[cfg(any(test, feature = "test-support"))]
    seen_user_stacks_len: usize,
}

impl SoftRunner {
    pub fn new(machine: SoftMachine<SoftCarrierMemory>, max_blocks: u64) -> Self {
        Self::with_budget(
            machine,
            carrick_softmmu::SoftBlockBudget::bounded(max_blocks),
        )
    }

    pub fn with_budget(
        mut machine: SoftMachine<SoftCarrierMemory>,
        max_blocks: carrick_softmmu::SoftBlockBudget,
    ) -> Self {
        let clock = machine.mem().tsc_clock();
        machine.set_shared_block_tsc_clock(clock);
        let chain_quantum = carrick_softmmu::block_cache::chain_quantum_for_owner();
        machine.cpu_mut().set_chain_links(chain_quantum > 1);
        // In-JIT chaining (#3863) is on unless exactly `CARRICK_SOFT_JIT_CHAIN=0`.
        machine
            .cpu_mut()
            .set_jit_chaining(carrick_softmmu::block_cache::jit_chain_for_owner());
        Self {
            machine,
            max_blocks,
            chain_quantum,
            trace: SoftRunTrace::default(),
            step_observer: None,
            step_irq_injector: None,
            #[cfg(any(test, feature = "test-support"))]
            first_user_blocks: None,
            #[cfg(any(test, feature = "test-support"))]
            seen_user_stacks: [0; MAX_SEEN_USER_STACKS],
            #[cfg(any(test, feature = "test-support"))]
            seen_user_stacks_len: 0,
        }
    }

    pub fn trace(&self) -> &SoftRunTrace {
        &self.trace
    }

    pub fn machine(&self) -> &SoftMachine<SoftCarrierMemory> {
        &self.machine
    }

    pub fn machine_mut(&mut self) -> &mut SoftMachine<SoftCarrierMemory> {
        &mut self.machine
    }

    pub(crate) fn refresh_memory(&mut self) -> Result<(), TrapError> {
        let (cpu, memory) = self.machine.parts_mut();
        if memory.refresh()?.invalidated_existing() {
            // Includes the execute plane. Cached blocks re-authenticate
            // the mapped frame and its code generation on their next entry.
            cpu.context_mut().flush_tlb();
        }
        Ok(())
    }

    pub(crate) fn admit_current_root(&mut self) -> Result<(), TrapError> {
        let root = self.machine.context().cr3 & !(PAGE_SIZE_4K - 1);
        self.machine.mem_mut().admit_root(root)
    }

    /// Run to the next carrier exit (port I/O or `HLT`). `None` is a stop
    /// without one, recorded in [`SoftRunTrace::stop`]; a `kicked` flag
    /// raised before a block stops the run as [`SoftStop::Kicked`].
    pub fn run(&mut self, kicked: Option<&AtomicBool>) -> Option<SoftMachineExit> {
        let stubs = DIRECT_VA + carrick_x86::fault_stub_base(LAYOUT)
            ..DIRECT_VA + carrick_x86::fault_tss_base(LAYOUT);
        self.trace.last_exit = None;
        self.trace.stop = None;
        if let Err(error) = self.machine.mem_mut().invalidate_host_writes() {
            self.trace.stop = Some(SoftStop::Emit {
                va: self.machine.context().rip,
                detail: error.to_string(),
            });
            return None;
        }
        let mut session = self.machine.running();
        loop {
            if kicked.is_some_and(|kick| {
                kick.load(Ordering::Acquire) && kick.swap(false, Ordering::AcqRel)
            }) {
                self.trace.stop = Some(SoftStop::Kicked);
                return None;
            }
            if self.max_blocks.is_exhausted(self.trace.blocks) {
                self.trace.stop = Some(SoftStop::StepBudget {
                    rip: session.context().rip,
                });
                return None;
            }
            let head = session.context().rip;
            let before_cpl = session.context().cpl;
            let cr3 = session.context().cr3;
            #[cfg(any(test, feature = "test-support"))]
            let first_user_block_before = self.first_user_blocks.is_some().then(|| {
                let ctx = session.context();
                (
                    ctx.gpr[carrick_softcpu_x86::reg::RSP],
                    ctx.lapic().highest_isr_vector(),
                    ctx.lapic().apic_id(),
                    self.trace.blocks,
                )
            });
            let (recent, deliveries) = (&mut self.trace.recent, &mut self.trace.deliveries);
            let mut started = |rip: u64| {
                if recent.len() == RECENT_BLOCKS {
                    recent.pop_front();
                }
                recent.push_back(rip);
            };
            started(head);
            // A per-block observer or injector sees every boundary, so its
            // run does not chain. Otherwise a launch runs to the quantum or
            // the block budget, whichever is nearer.
            let budget = if self.step_observer.is_some() || self.step_irq_injector.is_some() {
                1
            } else {
                self.max_blocks
                    .remaining(self.trace.blocks)
                    .map_or(self.chain_quantum, |rem| self.chain_quantum.min(rem))
                    .max(1)
            };
            let step = session.run_chain(
                budget,
                &|| kicked.is_some_and(|kick| kick.load(Ordering::Acquire)),
                |from, to| {
                    if stubs.contains(&to) && !stubs.contains(&from) {
                        deliveries.push((from, to));
                    }
                    started(to);
                },
            );
            self.trace.launches += 1;
            let (before, step) = match step {
                Ok(launch) => {
                    self.trace.blocks += launch.blocks;
                    (launch.last_rip, Ok(launch.exit))
                }
                Err(error) => {
                    self.trace.blocks += 1;
                    (head, Err(error))
                }
            };
            #[cfg(any(test, feature = "test-support"))]
            if let (Some(log), Some((before_rsp, before_isr, apic_id, blocks_before))) =
                (self.first_user_blocks.as_ref(), first_user_block_before)
            {
                let slot = usize::from(apic_id);
                if let Some(counter) = log.cpu_blocks.get(slot) {
                    counter.store(self.trace.blocks, Ordering::Release);
                }
                let after_isr = session.context().lapic().highest_isr_vector();
                if after_isr != before_isr
                    && after_isr.is_some()
                    && let Some(counter) = log.cpu_irqs.get(slot)
                {
                    counter.fetch_add(1, Ordering::Relaxed);
                }
                if before_cpl == 3 {
                    let stack_page = before_rsp.saturating_sub(1) & !(PAGE_SIZE_4K - 1);
                    if !self.seen_user_stacks[..self.seen_user_stacks_len].contains(&stack_page)
                        && self.seen_user_stacks_len < MAX_SEEN_USER_STACKS
                    {
                        self.seen_user_stacks[self.seen_user_stacks_len] = stack_page;
                        self.seen_user_stacks_len += 1;
                        log.entries
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .push(FirstUserBlock {
                                apic_id,
                                stack_page,
                                first_rip: head,
                                first_rsp: before_rsp,
                                at_block: blocks_before,
                            });
                    }
                }
            }
            let exit = match step {
                Err(error) => {
                    self.trace.stop = Some(SoftStop::Emit {
                        va: emit_va(&error),
                        detail: format!("{error:?}"),
                    });
                    return None;
                }
                Ok(None) => {
                    let rip = session.context().rip;
                    let new_cr3 = session.context().cr3;
                    // The trusted ring can switch to a new address space without
                    // a doorbell. MOV CR3 has already performed privilege checks
                    // and flushed the TLB. Admit the selected retained frame
                    // before the next instruction fetch or interrupt delivery.
                    if (cr3 ^ new_cr3) >= PAGE_SIZE_4K {
                        drop(session);
                        if let Err(error) = self.admit_current_root() {
                            self.trace.stop = Some(SoftStop::Emit {
                                va: rip,
                                detail: error.to_string(),
                            });
                            return None;
                        }
                        session = self.machine.running();
                    }
                    if stubs.contains(&rip) && !stubs.contains(&before) {
                        self.trace.deliveries.push((before, rip));
                    }
                    if let Some(observer) = self.step_observer.as_mut() {
                        let ctx = session.context();
                        observer(before_cpl, ctx.cpl, ctx.lapic().highest_isr_vector());
                    }
                    if let Some(injector) = self.step_irq_injector.as_mut() {
                        let ctx = session.context();
                        if let Some(vector) =
                            injector(before_cpl, ctx.cpl, ctx.lapic().highest_isr_vector())
                        {
                            session.inject_interrupt(vector);
                        }
                    }
                    continue;
                }
                Ok(Some(exit)) => exit,
            };
            let rax = session.context().gpr[carrick_softcpu_x86::reg::RAX];
            drop(session);
            match exit {
                SoftMachineExit::Hlt { .. }
                    if kicked.is_some_and(|kick| {
                        kick.load(Ordering::Acquire) && kick.swap(false, Ordering::AcqRel)
                    }) =>
                {
                    self.trace.stop = Some(SoftStop::Kicked);
                    return None;
                }
                SoftMachineExit::IoOut { .. }
                | SoftMachineExit::IoIn { .. }
                | SoftMachineExit::Hlt { .. } => {
                    self.trace.last_exit = Some((exit, rax));
                    return Some(exit);
                }
                SoftMachineExit::UnhandledSensitive { .. } => {
                    self.trace.stop = Some(SoftStop::Unsupported(exit));
                }
                SoftMachineExit::TripleFault { last_exception } => {
                    self.trace.stop = Some(SoftStop::TripleFault(last_exception));
                }
                SoftMachineExit::StepBudgetExhausted { rip, .. } => {
                    self.trace.stop = Some(SoftStop::StepBudget { rip });
                }
            }
            return None;
        }
    }
}

/// A stopped soft CPL0 carrier. The machine's memory view retains its own
/// `Arc` of every backing it places, so it never
/// depends on this carrier's custody for liveness.
pub struct SoftCarrier {
    runner: SoftRunner,
    /// The non-boot cores: slot `i` is `peers[i - 1]`.
    peers: Vec<SoftRunner>,
    custody: BootstrapCustody<SoftVm>,
    entry: u64,
    topology: carrick_hal::carrier::CarrierTopology<SoftX86Carrier>,
}

impl SoftCarrier {
    /// Boot the compiled production CPL0 ring image in the VM-free soft
    /// carrier with the topology captured by this carrier's runtime before any
    /// scheduling policy was installed, matching
    /// `Cpl0Carrier::boot_production_with_topology` (#3657).
    ///
    /// A topology minted for a different backend cannot be passed here:
    /// ```compile_fail,E0308
    /// use std::sync::Arc;
    /// use carrick_hal::carrier::{CarrierBackend, CarrierTopology};
    /// use carrick_vmm_soft::SoftCarrier;
    /// fn wrong_backend<B: CarrierBackend>(
    ///     inv: Arc<dyn carrick_mem::PhysicalFrameInventory>,
    ///     topology: &CarrierTopology<B>,
    /// ) {
    ///     let _ = SoftCarrier::boot_production_with_topology(inv, 0x20_000, None, topology);
    /// }
    /// ```
    pub fn boot_production_with_topology(
        frame_inventory: Arc<dyn PhysicalFrameInventory>,
        initial_extent_bytes: usize,
        ipc: Option<Arc<dyn carrick_el1_abi::IpcWindowBacking>>,
        topology: &carrick_hal::carrier::CarrierTopology<SoftX86Carrier>,
    ) -> Result<Self, TrapError> {
        const IMAGE: &[u8] = include_bytes!(env!("CARRICK_X86_CPL0_IMAGE"));
        validate_initial_extent_bytes(initial_extent_bytes)?;
        Self::boot_with_topology_inner(
            frame_inventory,
            SoftBootImage {
                elf: IMAGE,
                programs: [&[], &[]],
                initial_extent_bytes: Some(initial_extent_bytes),
                fixture_image: false,
                ipc,
            },
            carrick_softmmu::SoftBlockBudget::Unbounded,
            *topology,
        )
    }

    /// Boot `image` on one stopped soft CPU through the shared neutral
    /// preparation, memory installation and CPU state, in the KVM carrier's
    /// order. `max_blocks` bounds every later run.
    pub fn boot(
        frame_inventory: Arc<dyn PhysicalFrameInventory>,
        image: SoftBootImage<'_>,
        max_blocks: u64,
    ) -> Result<Self, TrapError> {
        let topology = carrick_hal::carrier::carrier_topology(&SoftX86Carrier);
        Self::boot_with_topology_inner(
            frame_inventory,
            image,
            carrick_softmmu::SoftBlockBudget::bounded(max_blocks),
            topology,
        )
    }

    fn boot_with_topology_inner(
        frame_inventory: Arc<dyn PhysicalFrameInventory>,
        image: SoftBootImage<'_>,
        max_blocks: carrick_softmmu::SoftBlockBudget,
        topology: carrick_hal::carrier::CarrierTopology<SoftX86Carrier>,
    ) -> Result<Self, TrapError> {
        let production = image.initial_extent_bytes.is_some();
        let prepared = prepare_boot(
            &*frame_inventory,
            image.elf,
            image.programs,
            false,
            image.initial_extent_bytes,
            image.fixture_image,
            image.ipc,
        )?;
        let vm = SoftVm::new();
        let BootMemory {
            memory,
            files,
            kernel_region,
            initial_extent,
        } = install_boot_memory(
            vm.clone(),
            &*frame_inventory,
            &prepared,
            false,
            image.initial_extent_bytes,
        )?;
        SoftVm::publish_backings(RetainedCarrierSlots::new(&memory)?)?;
        let PreparedBoot {
            ram,
            plan,
            boot,
            hardware_interrupts,
            kernel_pod_storage,
            ..
        } = prepared;
        let cpuid0 = soft_cpuid_for(0);
        let view0 = SoftCarrierMemory::new(&vm, LAYOUT.pml4_base)?;
        let mut machine = SoftMachine::new(view0, Box::new(cpuid0))
            .map_err(|error| fail(format!("soft CPU: {error:?}")))?;
        if production {
            machine.set_hlt_wait_timeout(Some(std::time::Duration::from_secs(3600)));
        }
        machine
            .context_mut()
            .lapic_mut()
            .attach_cluster(vm.cluster());
        let slot = carrick_guest_arch::CpuId::new(0);
        let state = BootCpuState::new(plan.entry, &boot, slot, hardware_interrupts, production)?;
        apply_boot_cpu_state(
            machine.context_mut(),
            &cpuid0,
            &state,
            hardware_interrupts,
            production,
        )?;

        let cpu_count = usize::from(topology.cpu_count().get().get());
        if cpu_count > carrick_x86::cpl0_entry::CPL0_MAX_CPUS {
            return Err(fail(
                "soft carrier CPU count exceeds the CPL0 per-CPU capacity",
            ));
        }
        let mut peer_machines = Vec::with_capacity(cpu_count.saturating_sub(1));
        for index in 1..cpu_count {
            let apic_id =
                u8::try_from(index).map_err(|_| fail("soft peer CPU index exceeds an APIC id"))?;
            let cpuid = soft_cpuid_for(apic_id);
            let view = SoftCarrierMemory::new(&vm, LAYOUT.pml4_base)?;
            let mut peer_machine = SoftMachine::new(view, Box::new(cpuid))
                .map_err(|error| fail(format!("soft peer CPU {index}: {error:?}")))?;
            if production {
                peer_machine.set_hlt_wait_timeout(Some(std::time::Duration::from_secs(3600)));
            }
            peer_machine
                .context_mut()
                .lapic_mut()
                .attach_cluster(vm.cluster());
            let peer_slot = carrick_guest_arch::CpuId::new(u32::from(apic_id));
            let peer_state = BootCpuState::new(
                plan.entry,
                &boot,
                peer_slot,
                hardware_interrupts,
                production,
            )?;
            apply_boot_cpu_state(
                peer_machine.context_mut(),
                &cpuid,
                &peer_state,
                hardware_interrupts,
                production,
            )?;
            peer_machines.push(peer_machine);
        }
        let hz = machine.context().tsc_hz();
        if hz == 0 {
            return Err(fail("soft CPU reported no usable TSC frequency"));
        }
        for slot_index in 0..cpu_count as u64 {
            let binding = ram
                .host_ptr(
                    META_GPA + BINDING_OFFSET + slot_index * STRIDE,
                    size_of::<CpuBinding>(),
                )
                .ok_or_else(|| fail("CPU binding backing"))?
                .cast::<CpuBinding>();
            // SAFETY: the CPU is stopped and `prepare_boot` initialized this
            // retained binding; atomic publication precedes guest entry.
            unsafe { (*binding).tsc_hz.store(hz, Ordering::Release) };
        }
        let frequency = NonZeroU64::new(hz)
            .ok_or_else(|| fail("soft carrier counter frequency absent or zero"))?;
        let zone = ram
            .host_ptr(
                META_GPA + carrick_x86_cpl0_host::cpl0_boot::X86_CPL0_ZONE_OFFSET,
                size_of::<carrick_x86_cpl0_host::cpl0_boot::X86Cpl0Zone>(),
            )
            .ok_or_else(|| fail("soft carrier capability zone backing"))?
            .cast::<carrick_x86_cpl0_host::cpl0_boot::X86Cpl0Zone>();
        // SAFETY: this stopped soft carrier owns the initialized zone.
        let capability_slot = unsafe { &*zone }.carrier_capabilities_slot();
        let branded = unsafe {
            carrick_hal::carrier::CarrierCapabilitiesSlot::<SoftX86Carrier>::from_raw(
                capability_slot,
            )
        };
        carrick_hal::carrier::stamp_carrier_capabilities::<SoftX86Carrier>(
            &topology,
            &branded,
            carrick_guest_arch::CounterFrequency::new(frequency),
        )
        .map_err(|_| fail("soft carrier capabilities refused or already stamped before boot"))?;
        let capabilities = capability_slot
            .read()
            .ok_or_else(|| fail("soft carrier capability stamp missing"))?;
        let lifecycle = ram
            .host_ptr(META_GPA, size_of::<carrick_el1_abi::ThreadLifecyclePage>())
            .ok_or_else(|| fail("soft carrier lifecycle page backing"))?
            .cast::<carrick_el1_abi::ThreadLifecyclePage>();
        // SAFETY: this stopped carrier owns the initialized root lifecycle page.
        unsafe { &*lifecycle }.publish_thread_executors(capabilities.executors());
        if hardware_interrupts {
            let apic0 = machine.context().lapic().apic_id();
            let routes = ram
                .host_ptr(META_GPA + ROUTES_OFFSET, size_of::<PublishedApicIds>())
                .ok_or_else(|| fail("APIC route table backing"))?
                .cast::<PublishedApicIds>();
            // SAFETY: stopped bootstrap initialized this retained table; no
            // guest or host reader exists before publication completes.
            let routes = unsafe { &*routes };
            if !routes.publish(slot, PublishedApicId(apic0)) {
                return Err(fail("invalid APIC slot publication"));
            }
            for (index, peer) in peer_machines.iter().enumerate() {
                let peer_slot = u32::try_from(index + 1)
                    .map(carrick_guest_arch::CpuId::new)
                    .map_err(|_| fail("soft peer CPU slot"))?;
                if !routes.publish(peer_slot, PublishedApicId(peer.context().lapic().apic_id())) {
                    return Err(fail("invalid APIC slot publication"));
                }
            }
        }
        let mut custody = BootstrapCustody::new(
            memory,
            ram,
            initial_extent,
            kernel_region,
            files,
            frame_inventory,
            kernel_pod_storage,
        )?;
        custody.set_syscall_entry(carrick_guest_arch::KernelVa::new(plan.entry));
        Ok(Self {
            topology,
            runner: SoftRunner::with_budget(machine, max_blocks),
            peers: peer_machines
                .into_iter()
                .map(|machine| SoftRunner::with_budget(machine, max_blocks))
                .collect(),
            custody,
            entry: plan.entry,
        })
    }

    /// The ring image's entry point.
    pub fn entry(&self) -> u64 {
        self.entry
    }

    pub fn carrier_capabilities(
        &self,
    ) -> Option<carrick_guest_arch::carrier_capabilities::CarrierCapabilities> {
        // SAFETY: this carrier retains its initialized zone until drop.
        unsafe {
            self.custody
                .metadata::<carrick_x86_cpl0_host::cpl0_boot::X86Cpl0Zone>(
                    carrick_x86_cpl0_host::cpl0_boot::X86_CPL0_ZONE_OFFSET,
                )
        }
        .carrier_capabilities()
    }

    /// Use the soft machine's exit-on-HLT mode on the stopped peers.
    /// The idle guest still has to execute HLT with no deliverable IRQ.
    #[cfg(feature = "test-support")]
    pub fn exit_on_peer_hlt(&mut self) {
        for peer in &mut self.peers {
            peer.machine_mut().set_hlt_wait_timeout(None);
        }
    }

    /// Attach a custom [`carrick_softcpu_x86::TscClock`] to the root soft CPU.
    pub fn set_clock(&mut self, clock: Arc<dyn carrick_softcpu_x86::TscClock>) {
        self.runner.machine_mut().set_clock_with_timer_wait(clock);
    }

    pub fn trace(&self) -> &SoftRunTrace {
        self.runner.trace()
    }

    pub fn machine(&self) -> &SoftMachine<SoftCarrierMemory> {
        self.runner.machine()
    }

    pub(crate) fn machine_mut(&mut self) -> &mut SoftMachine<SoftCarrierMemory> {
        self.runner.machine_mut()
    }

    /// Override the per-block TSC progress floor of this carrier's soft vCPUs
    /// and slot 0's future run block ceiling, before handing slot 0 to worker
    /// custody. Every vCPU moves to one new shared counter, so a read on one
    /// still includes its siblings' blocks.
    ///
    /// A test and fixture hook (`test-support`, #3718): production keeps the
    /// clock the carrier booted with.
    #[cfg(feature = "test-support")]
    pub fn set_execution_clock(&mut self, ticks_per_block: NonZeroU64, max_blocks: u64) {
        let clock = Arc::new(carrick_softcpu_x86::MonotonicTscClock::with_block_floor(
            0,
            ticks_per_block.get(),
        ));
        for peer in &mut self.peers {
            peer.machine_mut()
                .set_shared_block_tsc_clock(Arc::clone(&clock));
        }
        self.runner.machine_mut().set_shared_block_tsc_clock(clock);
        self.runner.max_blocks = carrick_softmmu::SoftBlockBudget::bounded(max_blocks);
    }

    /// Observe `(before_cpl, after_cpl, highest_isr_vector)` after each soft
    /// block retired on slot 0.
    pub fn set_step_observer(&mut self, observer: SoftStepObserver) {
        self.runner.step_observer = Some(observer);
    }

    /// Install a per-block callback on slot 0 that may inject a LAPIC interrupt
    /// vector before the next block executes.
    pub fn set_step_irq_injector(&mut self, injector: SoftStepIrqInjector) {
        self.runner.step_irq_injector = Some(injector);
    }

    /// Record the first CPL3 basic block each thread stack executes on each
    /// live soft vCPU without disabling block chaining (#3746).
    #[cfg(any(test, feature = "test-support"))]
    pub fn record_first_user_blocks(&mut self) -> FirstUserBlockLog {
        let log = Arc::new(FirstUserBlockLogInner::default());
        self.runner.first_user_blocks = Some(Arc::clone(&log));
        for peer in &mut self.peers {
            peer.first_user_blocks = Some(Arc::clone(&log));
        }
        FirstUserBlockLog(log)
    }

    /// Read `dst.len()` bytes at guest `va` through slot 0's translation in
    /// its current mode.
    pub fn read_guest_bytes(&mut self, va: u64, dst: &mut [u8]) -> Result<(), SoftMemoryFault> {
        let (cpu, memory) = self.runner.machine_mut().parts_mut();
        read_guest_bytes(cpu.context_mut(), memory, va, dst, SoftAccessKind::Read)
    }

    /// The soft core in CPU slot `index`.
    fn core(&self, index: usize) -> Result<&SoftRunner, TrapError> {
        match index {
            0 => Ok(&self.runner),
            _ => self
                .peers
                .get(index - 1)
                .ok_or_else(|| fail("unknown soft CPU")),
        }
    }

    /// The soft core in CPU slot `index`, with its CPUID view.
    fn core_mut(&mut self, index: usize) -> Result<(&mut SoftRunner, GuestCpuidView), TrapError> {
        let apic_id = u8::try_from(index).map_err(|_| fail("unknown soft CPU"))?;
        let core = match index {
            0 => &mut self.runner,
            _ => self
                .peers
                .get_mut(index - 1)
                .ok_or_else(|| fail("unknown soft CPU"))?,
        };
        Ok((core, soft_cpuid_for(apic_id)))
    }

    /// A non-boot soft core, by its CPU slot.
    fn peer_mut(&mut self, slot: usize) -> Result<(&mut SoftRunner, GuestCpuidView), TrapError> {
        if slot == 0 {
            return Err(fail("the boot soft CPU is not a peer"));
        }
        self.core_mut(slot)
    }

    /// Program a peer core's soft registers and memory view for the neutral
    /// peer handoff.
    fn program_initial_peer(
        &mut self,
        launch: carrick_x86_cpl0_host::cpl0_boot::InitialPeerLaunch,
    ) -> Result<(), TrapError> {
        let (peer, cpuid) = self.peer_mut(launch.slot)?;
        {
            let ctx = peer.machine_mut().context_mut();
            let mut vcpu = SoftBootVcpu::new(ctx, &cpuid);
            vcpu.set_gpr(X86Reg::Cr3, launch.cr3)?;
            vcpu.set_segment(X86Seg::Cs, SegmentDescriptor::code64(SegmentDpl::Kernel))?;
            vcpu.set_segment(
                X86Seg::Ss,
                SegmentDescriptor::flat_data(SegmentDpl::Kernel, 0),
            )?;
            vcpu.set_segment(
                X86Seg::Gs,
                SegmentDescriptor::flat_data(SegmentDpl::Kernel, launch.gs_base),
            )?;
            vcpu.set_gpr(X86Reg::Rip, launch.rip)?;
            vcpu.set_gpr(X86Reg::Rsp, launch.rsp)?;
            vcpu.set_gpr(X86Reg::Rflags, 2)?;
            ctx.set_kernel_gs_base(0)
                .map_err(|_| fail("initial peer UserGS"))?;
        }
        peer.machine_mut().mem_mut().refresh()?;
        peer.machine_mut().mem_mut().admit_root(launch.cr3)?;
        Ok(())
    }

    pub fn into_worker_parts(self) -> Result<SoftWorkerParts, TrapError> {
        self.into_worker_parts_inner(None, false)
    }

    fn into_worker_parts_inner(
        mut self,
        max_exits: Option<usize>,
        production_checks: bool,
    ) -> Result<SoftWorkerParts, TrapError> {
        carrick_x86_cpl0_host::cpl0_boot::prepare_worker_handoff(
            &mut self,
            max_exits,
            production_checks,
            Self::program_initial_peer,
        )?;
        let root_state = self
            .custody
            .worker_root_state(&carrick_x86::snapshot(&SoftCpuView(
                self.runner.machine().context(),
            ))?)?;
        let run = |slot| SoftRunContext {
            ram: Arc::clone(self.custody.ram()),
            actual_run: Arc::clone(self.custody.actual_run()),
            file_execution: Arc::clone(self.custody.file_execution()),
            slot: carrick_guest_arch::CpuId::new(slot),
            maintenance_root: self.custody.maintenance_root(),
        };
        let first_run = run(0);
        let peer_count =
            u32::try_from(self.peers.len()).map_err(|_| fail("soft peer CPU count"))?;
        let peer_runs: Vec<_> = (1..=peer_count).map(run).collect();
        let maintenance_root = self
            .custody
            .maintenance_root()
            .ok_or_else(|| fail("soft production run has no maintenance root"))?;
        // The ring switches to this custody-issued root without exiting to
        // the host. Admit it in every CPU view before any can run.
        self.runner
            .machine_mut()
            .mem_mut()
            .admit_root(maintenance_root.address().raw())?;
        for peer in &mut self.peers {
            peer.machine_mut()
                .mem_mut()
                .admit_root(maintenance_root.address().raw())?;
        }
        let Self {
            runner,
            peers,
            custody,
            ..
        } = self;
        let children = CarrierChildBindings::default();
        let mut cpus = Vec::with_capacity(1 + peers.len());
        cpus.push(Some(CarrierCpu::new_with_maintenance(
            claim_carrier_cpu_io(SoftCpuBackend::new(runner, soft_cpuid_for(0), first_run)),
            children.clone(),
            Some(maintenance_root),
        )?));
        for (index, (peer, run)) in peers.into_iter().zip(peer_runs).enumerate() {
            let apic_id = u8::try_from(index + 1)
                .map_err(|_| fail("soft peer CPU index exceeds an APIC id"))?;
            cpus.push(Some(CarrierCpu::new_with_maintenance(
                claim_carrier_cpu_io(SoftCpuBackend::new(peer, soft_cpuid_for(apic_id), run)),
                children.clone(),
                Some(maintenance_root),
            )?));
        }
        Ok(SoftWorkerParts::new(cpus, custody, root_state))
    }

    /// Run slot 0 to its next carrier exit (port I/O or `HLT`), or until it
    /// stops without one (recorded in [`SoftRunTrace::stop`]).
    pub fn run(&mut self) -> Option<SoftMachineExit> {
        if let Some(mm) = NonZeroU64::new(self.custody.initial_mm_key())
            && let Some(context) = self.custody.memory().root(mm)
            && let Err(error) = self
                .runner
                .machine_mut()
                .mem_mut()
                .admit_root(context.root.address().raw())
        {
            self.runner.trace.stop = Some(SoftStop::Emit {
                va: self.runner.machine().context().rip,
                detail: error.to_string(),
            });
            return None;
        }
        self.runner.run(None)
    }
}

impl Cpl0BootCarrier for SoftCarrier {
    type Memory = SoftVm;

    fn custody(&self) -> &BootstrapCustody<SoftVm> {
        &self.custody
    }

    fn custody_mut(&mut self) -> &mut BootstrapCustody<SoftVm> {
        &mut self.custody
    }

    fn cpu_count(&self) -> usize {
        1 + self.peers.len()
    }

    fn cpu_gpr(&self, index: usize, reg: X86Reg) -> Result<u64, TrapError> {
        let runner = self.core(index)?;
        let ctx = runner.machine().context();
        Ok(match reg {
            X86Reg::Cr3 => ctx.cr3,
            X86Reg::Rax => ctx.gpr[carrick_softcpu_x86::reg::RAX],
            X86Reg::Rip => ctx.rip,
            _ => return Err(fail("soft boot register")),
        })
    }

    fn enter_kernel(&mut self, index: usize, entry: KernelEntry) -> Result<(), TrapError> {
        let (runner, cpuid) = self.core_mut(index)?;
        let ctx = runner.machine_mut().context_mut();
        // The shared X86Vcpu setters own the soft segment and MSR encodings.
        let mut vcpu = SoftBootVcpu::new(ctx, &cpuid);
        vcpu.set_segment(X86Seg::Cs, SegmentDescriptor::code64(SegmentDpl::Kernel))?;
        vcpu.set_segment(
            X86Seg::Ss,
            SegmentDescriptor::flat_data(SegmentDpl::Kernel, 0),
        )?;
        vcpu.set_gs_base(entry.gs_base)?;
        vcpu.set_gpr(X86Reg::Rip, entry.rip)?;
        vcpu.set_gpr(X86Reg::Rdi, entry.rdi)?;
        vcpu.set_gpr(X86Reg::Rsp, entry.rsp)?;
        vcpu.set_gpr(X86Reg::Rflags, 2)?;
        runner
            .machine_mut()
            .context_mut()
            .set_kernel_gs_base(0)
            .map_err(|_| fail("production user GS initialization"))
    }

    fn run_cpu(&mut self, index: usize) -> Result<VcpuExit, TrapError> {
        let exit = if index == 0 {
            self.run()
        } else {
            let initial_root = NonZeroU64::new(self.custody.initial_mm_key())
                .and_then(|mm| self.custody.memory().root(mm))
                .map(|context| context.root.address().raw());
            let (peer, _) = self.peer_mut(index)?;
            if let Some(root) = initial_root
                && let Err(error) = peer.machine_mut().mem_mut().admit_root(root)
            {
                return Err(fail(error.to_string()));
            }
            peer.run(None)
        };
        let stop = &self.core(index)?.trace().stop;
        match exit {
            Some(SoftMachineExit::IoOut {
                port, size, value, ..
            }) => Ok(VcpuExit::IoOut {
                port,
                data: value.to_le_bytes()[..usize::from(size)].to_vec(),
            }),
            Some(SoftMachineExit::Hlt { .. }) => Ok(VcpuExit::Halt),
            Some(exit) => Err(fail(format!("soft carrier exit {exit:?}"))),
            None => Err(fail(format!("soft carrier stopped: {:?}", stop))),
        }
    }

    fn append_debug_state(&self, index: usize, detail: &mut String) {
        let Ok(runner) = self.core(index) else {
            return;
        };
        let ctx = runner.machine().context();
        detail.push_str(&format!(
            " (soft[{index}] rip={:#x} cpl={} cr3={:#x} rax={:#x} blocks={})",
            ctx.rip,
            ctx.cpl,
            ctx.cr3,
            ctx.gpr[carrick_softcpu_x86::reg::RAX],
            runner.trace().blocks
        ));
    }
}

impl ProductionCpl0Carrier for SoftCarrier {
    const BACKEND_LABEL: &'static str = "soft-x86-cpl0";
    type CpuIo = SoftCpuIo;

    fn cpu0_tsc(&self) -> Option<u64> {
        use carrick_softcpu_x86::TscClock as _;
        Some(self.custody.memory().vm().tsc_clock().now_tsc(SOFT_TSC_HZ))
    }

    fn vcpu_budget(&self) -> usize {
        self.topology.vcpu_budget().get().get() as usize
    }

    fn host_stage2_fault_source(
        &self,
    ) -> Option<Arc<dyn carrick_x86_cpl0_host::cpl0_boot::HostStage2FaultSource>> {
        // A software MMU translates directly without hypervisor stage-2 fills.
        None
    }

    fn into_worker_parts(self, max_exits: usize) -> Result<SoftWorkerParts, TrapError> {
        self.into_worker_parts_inner(Some(max_exits), true)
    }
}

const fn emit_va(error: &EmitError) -> u64 {
    match *error {
        EmitError::EncodeFailed { va, .. }
        | EmitError::HostJit { va, .. }
        | EmitError::ForeignInventory { va }
        | EmitError::InventoryTerminal { va } => va,
    }
}

#[cfg(all(test, target_arch = "x86_64", target_os = "linux"))]
mod in_flight_event_tests {
    use super::*;
    use carrick_hal::carrier::stop::{LeaderSavePoint, TransientSaveReason};
    use carrick_softcpu_x86::{X86Exception, X86ExceptionVector};
    use carrick_x86_cpl0_host::cpl0_boot::{
        InitialReservationLimits, InitialTaskBinding, VisibleRootIdentity,
        initial_extent_bytes_for, load_guest_mm,
    };

    const PRODUCTION: &[u8] = include_bytes!(env!("CARRICK_X86_CPL0_IMAGE"));
    const TINY_EXIT: &[u8] = &[
        0x31, 0xff, // xor edi, edi
        0xb8, 0xe7, 0, 0, 0, // mov eax, 231 (exit_group)
        0x0f, 0x05, // syscall
        0x0f, 0x0b, // ud2
    ];

    fn tiny_static_elf() -> Vec<u8> {
        const BASE: u64 = 0x40_0000;
        const HEADERS: u64 = 64 + 56;
        let size = HEADERS + TINY_EXIT.len() as u64;
        let mut elf = Vec::new();
        elf.extend_from_slice(b"\x7fELF");
        elf.extend_from_slice(&[2, 1, 1, 0]);
        elf.extend_from_slice(&[0; 8]);
        elf.extend_from_slice(&2u16.to_le_bytes());
        elf.extend_from_slice(&62u16.to_le_bytes());
        elf.extend_from_slice(&1u32.to_le_bytes());
        elf.extend_from_slice(&(BASE + HEADERS).to_le_bytes());
        elf.extend_from_slice(&64u64.to_le_bytes());
        elf.extend_from_slice(&0u64.to_le_bytes());
        elf.extend_from_slice(&0u32.to_le_bytes());
        elf.extend_from_slice(&64u16.to_le_bytes());
        elf.extend_from_slice(&56u16.to_le_bytes());
        elf.extend_from_slice(&1u16.to_le_bytes());
        elf.extend_from_slice(&[0; 6]);
        elf.extend_from_slice(&1u32.to_le_bytes());
        elf.extend_from_slice(&5u32.to_le_bytes());
        elf.extend_from_slice(&0u64.to_le_bytes());
        elf.extend_from_slice(&BASE.to_le_bytes());
        elf.extend_from_slice(&BASE.to_le_bytes());
        elf.extend_from_slice(&size.to_le_bytes());
        elf.extend_from_slice(&size.to_le_bytes());
        elf.extend_from_slice(&0x1000u64.to_le_bytes());
        elf.extend_from_slice(TINY_EXIT);
        elf
    }

    #[test]
    fn soft_x86_leader_save_point_defers_and_refuses_detach_on_pending_exception_and_shadow() {
        let elf = tiny_static_elf();
        let program =
            carrick_mem::elf::ElfProgram::load(&elf, 62, &|_| None).expect("parse tiny ELF");
        let image = carrick_mem::x86_initial_image::prepare_x86_elf(&program)
            .expect("prepare static x86 ELF");
        let extent = initial_extent_bytes_for(&image, &[], &[]).expect("initial extent");

        for case in ["pending_exception", "interrupt_shadow", "clean"] {
            let inventory: Arc<dyn carrick_hal::PhysicalFrameInventory> =
                Arc::new(carrick_kernel::kernel::FrameInventoryAuthority::new())
                    .physical_projection(Arc::new(carrick_kernel::kernel::ObjectIdRegistry::new()));
            let mut carrier = SoftCarrier::boot(
                inventory,
                SoftBootImage {
                    elf: PRODUCTION,
                    programs: [&[], &[]],
                    initial_extent_bytes: Some(extent),
                    fixture_image: false,
                    ipc: None,
                },
                4_000_000,
            )
            .expect("boot soft carrier");
            carrier
                .custody_mut()
                .bind_initial_task_identity(InitialTaskBinding {
                    mm: carrick_guest_arch::MmGeneration::new(
                        NonZeroU64::new(911).expect("nonzero"),
                    ),
                    task: carrick_sched_core::process::TaskKey {
                        id: carrick_sched_core::process::TaskId::from_registry_allocation(
                            std::num::NonZeroI32::new(67).expect("nonzero"),
                        ),
                        serial: carrick_sched_core::process::TaskSerial::from_registry_allocation(
                            NonZeroU64::new(700).expect("nonzero"),
                        ),
                    },
                    thread: carrick_sched_core::ThreadIdentity {
                        tid: 67,
                        serial: 701,
                        mm: 0,
                        file_table: 702,
                        generation: 1,
                        affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                        affinity: 3,
                        lifecycle_page: 0,
                        control_slot: 0,
                    },
                    visible: VisibleRootIdentity::of_namespace(Some(67), Some(67))
                        .expect("visible identity"),
                })
                .expect("bind root identity");
            load_guest_mm(
                &mut carrier,
                &image,
                &[],
                &[],
                InitialReservationLimits::UNLIMITED,
            )
            .expect("load guest mm");

            match case {
                "pending_exception" => {
                    carrier.runner.machine_mut().context_mut().pending_exception =
                        Some(X86Exception::new(
                            X86ExceptionVector::PageFault,
                            0x40_17ba,
                            Some(0x7),
                            Some(0x40_3040),
                        ));
                }
                "interrupt_shadow" => {
                    carrier.runner.machine_mut().context_mut().interrupt_shadow = true;
                }
                _ => {}
            }

            let workers = carrier.into_worker_parts().expect("worker handoff");
            let (root, factory) =
                workers.into_factory(carrick_kernel::dispatch::serve_native_entropy);
            let task = root.binding().task();
            let mut lease = factory.claim(0).expect("claim slot 0");
            lease.cpu_mut().load(root.clone()).expect("load root");

            if case == "clean" {
                assert_eq!(
                    lease.leader_save_point(task).expect("clean save point"),
                    LeaderSavePoint::Saveable
                );
                let saved = lease
                    .cpu_mut()
                    .save_and_detach(task)
                    .expect("clean soft x86 leader must detach");
                assert_eq!(saved.state(), root.state());
                lease
                    .cpu_mut()
                    .audit_idle()
                    .expect("detached soft CPU idle");
            } else {
                assert_eq!(
                    lease.leader_save_point(task).expect("in-flight save point"),
                    LeaderSavePoint::DeferredTransient(TransientSaveReason::InFlightEvent),
                    "case={case}: soft x86 in-flight state must defer save point"
                );
                assert!(
                    lease.save_kernel_stack(task).is_err(),
                    "case={case}: save_kernel_stack must refuse in-flight state"
                );
                assert!(
                    lease.cpu_mut().save_and_detach(task).is_err(),
                    "case={case}: save_and_detach must refuse in-flight state"
                );
                assert_eq!(
                    lease.cpu().loaded_binding(),
                    Some(root.binding()),
                    "case={case}: refusal must keep loaded custody intact"
                );
            }
        }
    }
}
