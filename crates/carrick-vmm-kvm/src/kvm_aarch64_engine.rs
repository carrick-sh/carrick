//! The KVM aarch64 backend on the shared `carrick-aarch64` scaffold (Stage 2).
//!
//! `KvmAarch64Vmm` (+ `impl Aarch64Vcpu for KvmVcpu`) is the thin per-VMM trait
//! pair the generic [`carrick_aarch64::Aarch64EngineCore`] is parameterized over.
//! It replaces the hand-rolled `KvmTrapEngine`: the trap loop, register walk,
//! guest-memory access, stage-1 page-table edits, snapshot/restore pair, fork
//! sequencing, and the threaded lifecycle all now live ONCE in `carrick-aarch64`;
//! this module supplies only the KVM-specific marshalling.
//!
//! KVM answers the aarch64 quirk seams the same way it does on x86:
//!   - `fork_ram_strategy` → `Cow` (`MAP_PRIVATE` windows inherit via Linux COW —
//!     correct POSIX fork divergence for free; HVF's `MAP_SHARED` windows must
//!     `EagerCopy`).
//!   - `handle_memory_exit` → the default `Ok(false)` (siblings share ONE VM; no
//!     HVF-style lazy high-VA alias re-map).
//!   - `set_hardware_tso`/`set_memory_model` → the no-op defaults (no Rosetta-on-arm
//!     `ACTLR_EL1.EnTSO` on KVM).
//!
//! The trap surface is the MMIO-sentinel vehicle: the EL1 vector's sentinel store
//! faults out as `KVM_EXIT_MMIO { gpa }`, and [`KvmVcpu`]'s `run()` decode maps
//! `gpa == SENTINEL_GPA` → `Syscall`, `FAULT_SENTINEL_GPA` → `EL0Fault`,
//! `MAINT_SENTINEL_GPA` → `MaintenanceDone`, and `KVM_RUN` EINTR → `Kicked`.

use std::sync::Arc;

use carrick_aarch64::{
    Aarch64EngineCore, Aarch64Exit, Aarch64Vcpu, Aarch64VcpuSnapshot, Aarch64Vmm, ForkRamStrategy,
};
use carrick_guest_mem::protections::MemoryProtections;
use carrick_guest_mem::zero_range_chunked;
use carrick_guest_mem::{Gpa, HostVa, MemoryError, SharedFutexLocation};
use carrick_hal::{
    GuestEntryRegs, GuestVmBackend, HostAliasBacking, HvVcpu, HvVm, MemPerms, OsError, Reg, SysReg,
    TrapError, VcpuExit, VcpuRegistry,
};
use carrick_mem::memory::AddressSpace;

use crate::guest_setup::{
    BroughtUp, FAULT_SENTINEL_GPA, GuestRam, GuestRamKvmExt, MAINT_SENTINEL_GPA, SENTINEL_GPA,
    bring_up as ram_bring_up, populate_vdso_vvar, program_sysregs,
};
use crate::kvm::{KvmVcpu, KvmVm, SharedVmHandle, VcpuLiveTicket};
use crate::kvm_kicker::{KvmKickHandle, KvmKicker};

/// The public engine type: the KVM aarch64 lane IS `Aarch64EngineCore<KvmAarch64Vmm>`.
pub type KvmAarch64Engine = Aarch64EngineCore<KvmAarch64Vmm>;

/// KVM's measured carrier inputs before the VM record is stamped.
pub struct KvmArmCarrier;
impl carrick_hal::carrier::CarrierBackend for KvmArmCarrier {
    type Image = carrick_hal::carrier::El1Image;
    const PROFILE: carrick_hal::carrier::CarrierProfile = KvmAarch64Vmm::PROFILE;
    fn per_vm_vcpu_max(&self) -> core::num::NonZeroU32 {
        core::num::NonZeroU32::new(u32::try_from(crate::kvm::max_vcpus()).unwrap_or(u32::MAX))
            .unwrap_or(core::num::NonZeroU32::MIN)
    }
}

/// Bring up the guest from a freestanding ELF image and return an engine parked
/// at the EL1 trampoline (the first `next_syscall` runs into EL0). Mirrors the
/// x86 lane's `bring_up` → `X86EngineCore::from_parts`.
pub fn bring_up(image: &AddressSpace) -> Result<KvmAarch64Engine, TrapError> {
    let topology = carrick_hal::carrier::carrier_topology(&KvmArmCarrier);
    let BroughtUp {
        vm,
        vcpu,
        ram,
        entry: _,
    } = ram_bring_up(image).map_err(|e| TrapError::Hypervisor(e.to_string()))?;
    let frequency =
        std::num::NonZeroU64::new(crate::guest_setup::host_cntfrq_el0()).ok_or_else(|| {
            TrapError::Hypervisor("KVM ARM counter frequency absent or zero before boot".into())
        })?;
    let capabilities = publish_carrier_facts(
        image,
        &ram,
        &topology,
        carrick_guest_arch::CounterFrequency::new(frequency),
        None,
    )?;
    let vmm = KvmAarch64Vmm {
        vm,
        ram,
        capabilities,
        topology,
    };
    Ok(Aarch64EngineCore::from_parts(vmm, vcpu))
}

fn publish_carrier_facts(
    image: &AddressSpace,
    ram: &GuestRam,
    topology: &carrick_hal::carrier::CarrierTopology<KvmArmCarrier>,
    counter: carrick_guest_arch::CounterFrequency,
    expected: Option<carrick_guest_arch::carrier_capabilities::CarrierCapabilities>,
) -> Result<carrick_guest_arch::carrier_capabilities::CarrierCapabilities, TrapError> {
    let local_slot = carrick_sched_core::CarrierCapabilitiesSlot::new();
    let zone = if has_el1_zone(image) {
        let ptr = ram
            .host_ptr(
                carrick_el1_abi::EL1_ZONE_BASE,
                core::mem::size_of::<carrick_el1_abi::ZoneTables>(),
            )
            .ok_or_else(|| {
                TrapError::Hypervisor("KVM ARM carrier capability zone missing before boot".into())
            })?;
        // SAFETY: the stopped VM owns this aligned retained EL1 zone mapping.
        let zone = unsafe { &*ptr.cast::<carrick_el1_abi::ZoneTables>() };
        Some(zone)
    } else {
        None
    };
    let slot = zone.map_or(&local_slot, |zone| zone.carrier_capabilities_slot());
    let branded =
        unsafe { carrick_hal::carrier::CarrierCapabilitiesSlot::<KvmArmCarrier>::from_raw(slot) };
    carrick_hal::carrier::stamp_carrier_capabilities::<KvmArmCarrier>(topology, &branded, counter)
        .map_err(|error| TrapError::Hypervisor(format!("KVM ARM capability stamp: {error:?}")))?;
    let record = slot.read().ok_or_else(|| {
        TrapError::Hypervisor("KVM ARM capability stamp missing after publication".into())
    })?;
    if let Some(zone) = zone {
        zone.publish_stamped_carrier_topology().ok_or_else(|| {
            TrapError::Hypervisor("KVM ARM online topology missing after stamp".into())
        })?;
    }
    if expected.is_some_and(|old| old != record) {
        return Err(TrapError::Hypervisor(
            "KVM ARM capability topology changed at exec".into(),
        ));
    }
    Ok(record)
}

fn has_el1_zone(image: &AddressSpace) -> bool {
    image
        .regions()
        .iter()
        .any(|region| region.start == carrick_mem::memory::LINUX_EL1_KERNEL_BASE)
}

// ─── impl Aarch64Vcpu for KvmVcpu ────────────────────────────────────────────

/// Gated (CARRICK_MEM_DEBUG) diagnostic for a failed syscall-path guest access:
/// prints the address, length, and the calling thread's window view so a
/// cross-thread translation miss (a stale per-sibling `GuestRam` snapshot) is
/// visible. No-op unless the env var is set, so it never costs the hot path.
fn mem_debug(op: &str, ram: &GuestRam, address: u64, length: usize) {
    if std::env::var_os("CARRICK_MEM_DEBUG").is_some() {
        let tid = unsafe { libc::syscall(libc::SYS_gettid) };
        eprintln!(
            "[MEMDBG tid={tid} {op} FAIL] {}",
            ram.debug_access(address, length)
        );
    }
}

fn os_to_trap(e: OsError) -> TrapError {
    TrapError::Hypervisor(e.to_string())
}

impl Aarch64Vcpu for KvmVcpu {
    fn get_reg(&self, r: Reg) -> Result<u64, TrapError> {
        <Self as HvVcpu>::reg(self, r).map_err(os_to_trap)
    }
    fn set_reg(&mut self, r: Reg, v: u64) -> Result<(), TrapError> {
        <Self as HvVcpu>::set_reg(self, r, v).map_err(os_to_trap)
    }
    fn get_sys_reg(&self, r: SysReg) -> Result<u64, TrapError> {
        KvmVcpu::get_sys_reg(self, r).map_err(os_to_trap)
    }
    fn set_sys_reg(&mut self, r: SysReg, v: u64) -> Result<(), TrapError> {
        <Self as HvVcpu>::set_sys_reg(self, r, v).map_err(os_to_trap)
    }

    fn get_vreg(&self, n: u32) -> Result<u128, TrapError> {
        KvmVcpu::get_vreg(self, n).map_err(os_to_trap)
    }
    fn set_vreg(&mut self, n: u32, v: u128) -> Result<(), TrapError> {
        KvmVcpu::set_vreg(self, n, v).map_err(os_to_trap)
    }
    fn get_fpcr(&self) -> Result<u64, TrapError> {
        KvmVcpu::get_fpcr(self).map(u64::from).map_err(os_to_trap)
    }
    fn set_fpcr(&mut self, v: u64) -> Result<(), TrapError> {
        KvmVcpu::set_fpcr(self, v as u32).map_err(os_to_trap)
    }
    fn get_fpsr(&self) -> Result<u64, TrapError> {
        KvmVcpu::get_fpsr(self).map(u64::from).map_err(os_to_trap)
    }
    fn set_fpsr(&mut self, v: u64) -> Result<(), TrapError> {
        KvmVcpu::set_fpsr(self, v as u32).map_err(os_to_trap)
    }

    fn get_esr_el1(&self) -> Result<u64, TrapError> {
        KvmVcpu::get_esr_el1(self).map_err(os_to_trap)
    }
    fn get_far_el1(&self) -> Result<u64, TrapError> {
        KvmVcpu::get_far_el1(self).map_err(os_to_trap)
    }

    fn snapshot(&self) -> Result<Aarch64VcpuSnapshot, TrapError> {
        KvmVcpu::snapshot(self).map_err(os_to_trap)
    }
    fn restore(&mut self, snap: &Aarch64VcpuSnapshot) -> Result<(), TrapError> {
        KvmVcpu::restore(self, snap).map_err(os_to_trap)
    }

    fn get_saved_x9(&self) -> Result<Option<u64>, TrapError> {
        // The EL1 sentinel vector stashed the guest's live x9 in TPIDR_EL1 (the
        // sentinel store clobbers x9). The shared `complete_syscall` reads it back
        // from here to restore x9 on every syscall return (the Linux aarch64 ABI
        // preserves x1..x30; musl's `__expand_heap` holds its malloc-context
        // pointer in x9 across `brk(2)`). On KVM TPIDR_EL1 is free for this. `Some`
        // ⟹ the vehicle clobbered x9, so `complete_syscall` writes it back.
        KvmVcpu::get_tpidr_el1(self).map(Some).map_err(os_to_trap)
    }

    fn run(&mut self) -> Result<Aarch64Exit, TrapError> {
        // Decode the native KVM trap surface (`VcpuExit`) into the neutral
        // `Aarch64Exit` the shared engine matches on. Lifted from the old
        // `KvmTrapEngine::next_syscall` exit match (byte-identical semantics).
        match <Self as HvVcpu>::run(self).map_err(os_to_trap)? {
            VcpuExit::MmioWrite { gpa, .. } if gpa == SENTINEL_GPA => {
                // The EL0 `svc` re-entered EL1 and hit the sentinel store. The
                // hardware already set ELR_EL1 = (svc addr + 4) on the exception,
                // and the EL1 vector's own `eret` (after the sentinel store)
                // consumes it — so the engine does NOT touch the PC; it just reads
                // the syscall frame. `resume_pc` rides ELR_EL1 for the §2.1 state.
                let frame =
                    carrick_hal::read_aarch64_syscall_frame(|r| <Self as HvVcpu>::reg(self, r))
                        .map_err(os_to_trap)?;
                let resume_pc = <Self as HvVcpu>::reg(self, Reg::ElrEl1).map_err(os_to_trap)?;
                Ok(Aarch64Exit::Syscall {
                    frame,
                    resume_pc,
                    current_guest_sp: None,
                })
            }
            VcpuExit::MmioWrite { gpa, .. } if gpa == FAULT_SENTINEL_GPA => {
                // An EL0 SYNCHRONOUS FAULT (data/instruction abort, alignment)
                // vectored into the EL1 sentinel slot, which read ESR.EC, saw it
                // was not an `svc`, and stored to FAULT_SENTINEL_GPA. (A bare EL0
                // abort is NOT a KVM_RUN exit — KVM steers it to the guest's own
                // VBAR_EL1 — so this is the ONLY way it reaches the host.) Capture
                // the still-pristine EL0 fault state (the vector clobbered only x9)
                // and surface EL0Fault; the shared loop's fault path maps ESR.EC ->
                // SIGSEGV/SIGBUS and injects the handler (or terminates).
                // `from_el0_direct = false`: the EL1 vector latched ELR_EL1, and
                // inject_signal redirects ELR_EL1 (the syscall-path mechanism)
                // which the vector's `eret` then consumes — exactly like a syscall
                // return.
                let syndrome = KvmVcpu::get_esr_el1(self).map_err(os_to_trap)?;
                let far = KvmVcpu::get_far_el1(self).map_err(os_to_trap)?;
                let g = |r: Reg| <Self as HvVcpu>::reg(self, r).map_err(os_to_trap);
                Ok(Aarch64Exit::EL0Fault {
                    syndrome,
                    elr: g(Reg::ElrEl1)?,
                    far,
                    x16: g(Reg::X(16))?,
                    x17: g(Reg::X(17))?,
                    x29: g(Reg::X(29))?,
                    x30: g(Reg::X(30))?,
                    sp: g(Reg::Sp)?,
                    from_el0_direct: false,
                })
            }
            VcpuExit::MmioWrite { gpa, .. } if gpa == MAINT_SENTINEL_GPA => {
                // The EL1 stage-1 maintenance trampoline finished its
                // `dsb sy; tlbi vmalle1is; dsb sy; isb` and stored to
                // MAINT_SENTINEL_GPA — the KVM completion vehicle (in place of HVF's
                // `hvc #1`). The shared `run_el1_maintenance` loop matches on this.
                Ok(Aarch64Exit::MaintenanceDone)
            }
            VcpuExit::MmioWrite { gpa, data, len } => {
                let pc = <Self as HvVcpu>::reg(self, Reg::Pc).unwrap_or(0);
                let elr = <Self as HvVcpu>::reg(self, Reg::ElrEl1).unwrap_or(0);
                let g = |n: u32| <Self as HvVcpu>::reg(self, Reg::X(n)).unwrap_or(0);
                Err(TrapError::UnexpectedExit {
                    reason: format!(
                        "MMIO at non-sentinel gpa=0x{gpa:x} data=0x{data:x} len={len} \
                         pc=0x{pc:x} elr=0x{elr:x} x0=0x{:x} x1=0x{:x} x8=0x{:x} sp=0x{:x}",
                        g(0),
                        g(1),
                        g(8),
                        <Self as HvVcpu>::reg(self, Reg::Sp).unwrap_or(0),
                    ),
                })
            }
            // A WFI/halt with no pending syscall.
            VcpuExit::Halt => Ok(Aarch64Exit::Halt),
            VcpuExit::Kicked => Ok(Aarch64Exit::Kicked),
            VcpuExit::Exception { syndrome, far } => Err(TrapError::UnexpectedException {
                syndrome,
                virtual_address: far,
                physical_address: far,
            }),
            // IoOut: the x86-KVM doorbell — never occurs on aarch64 KVM.
            VcpuExit::IoOut { port, .. } => Err(TrapError::UnexpectedExit {
                reason: format!("unexpected IoOut on port=0x{port:04x} (aarch64 KVM path)"),
            }),
        }
    }

    fn kick(&self) -> Result<(), TrapError> {
        <Self as HvVcpu>::kick(self).map_err(os_to_trap)
    }
    // set_hardware_tso / set_memory_model keep the no-op trait defaults: KVM has
    // no Rosetta-on-arm ACTLR_EL1.EnTSO entrypoint.
}

// ─── KvmAarch64Vmm ───────────────────────────────────────────────────────────

/// The KVM aarch64 `Aarch64Vmm`: a `KvmVm` plus the `GuestRam` window table
/// backing it. One per guest process. The shared engine drives memory through
/// the translated-access / page-table hooks and lifecycle through `add_vcpu` /
/// the sibling+fork hooks.
pub struct KvmAarch64Vmm {
    /// The live VM. Held (not `_`-prefixed) because `fork` swaps in a freshly
    /// rebuilt VM on the child side; the field's host-mmap-backed slots must stay
    /// alive for the new vCPU to run.
    vm: KvmVm,
    ram: GuestRam,
    capabilities: carrick_guest_arch::carrier_capabilities::CarrierCapabilities,
    topology: carrick_hal::carrier::CarrierTopology<KvmArmCarrier>,
}

impl GuestVmBackend for KvmAarch64Vmm {
    fn host_ptr(&self, gpa: u64, len: usize) -> Option<*mut u8> {
        self.ram.host_ptr(gpa, len)
    }

    fn write_gpa(&self, gpa: u64, bytes: &[u8]) -> Result<(), TrapError> {
        let host = self.ram.host_ptr(gpa, bytes.len()).ok_or_else(|| {
            TrapError::Hypervisor(format!("kvm-aarch64: write_gpa 0x{gpa:x} unmapped"))
        })?;
        // SAFETY: host_ptr proved [host, host+len) is within a live window.
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), host, bytes.len()) };
        Ok(())
    }

    fn fork_ram_strategy(&self) -> ForkRamStrategy {
        // KVM: MAP_PRIVATE windows inherit via COW; nothing is frozen/copied.
        ForkRamStrategy::Cow
    }

    fn wait_for_vcpu_slot() {
        // NO-OP for KVM: there is no Apple-HVF-style concurrent-vCPU cap (HVF
        // limits ~64 concurrent vCPUs; KVM has no such admission gate), so a
        // sibling never has to wait for a slot before KVM_CREATE_VCPU.
    }
}

impl Aarch64Vmm for KvmAarch64Vmm {
    // KVM ARM keeps the trait defaults for `prepare_exec_address_space`
    // (exact exec replacement refused), `frame_cow_authority` and
    // `private_file_view_granule`: exec, guest COW grants and owner file
    // grants are not implemented here.
    const PROFILE: carrick_hal::carrier::CarrierProfile = {
        use carrick_guest_arch::carrier_capabilities::{
            CowSupply, ExecVenue, HostThreadBirth, ImplementedPolicies, JobControl,
            PrivateFileVenue, ProcessFork, SignalDelivery, TimerDelivery,
        };
        carrick_hal::carrier::CarrierProfile {
            executors: carrick_el1_abi::ThreadExecutors::Siblings,
            policies: ImplementedPolicies {
                process_fork: ProcessFork::Native,
                exec_venue: ExecVenue::Refused,
                signal_delivery: SignalDelivery::Full,
                timer_delivery: TimerDelivery::Full,
                job_control: JobControl::Served,
                cow_supply: CowSupply::HostOnly,
                private_file_venue: PrivateFileVenue::HostEager,
                host_thread_birth: HostThreadBirth::Served,
            },
        }
    };

    fn carrier_counter_frequency(&self) -> Result<carrick_guest_arch::CounterFrequency, TrapError> {
        let frequency = std::num::NonZeroU64::new(crate::guest_setup::host_cntfrq_el0())
            .ok_or_else(|| {
                TrapError::Hypervisor(
                    "KVM ARM counter frequency absent or zero before guest entry".into(),
                )
            })?;
        Ok(carrick_guest_arch::CounterFrequency::new(frequency))
    }

    /// KVM AArch64 has no owner frame-grant custody: a lazy file grant
    /// reaching it fails the run, never a declined fault and a wrong signal.
    fn prepare_owner_frame_grant(
        &self,
        _target: carrick_aarch64::user_transfer::TransferTarget,
        _window: carrick_el1_abi::PortalGrantWindow,
    ) -> Result<carrick_aarch64::user_transfer::TransferPreparation, TrapError> {
        Err(TrapError::Hypervisor(
            "KVM AArch64 does not serve lazy owner file grants".to_owned(),
        ))
    }

    /// KVM keeps no per-frame cleanliness: every executable publication
    /// invalidates its frame.
    fn publish_user_executable(
        &self,
        output: u64,
        len: u64,
    ) -> Result<(), carrick_mmu_core::aarch64::PageTableError> {
        let size = usize::try_from(len)
            .map_err(|_| carrick_mmu_core::aarch64::PageTableError::BadAddress)?;
        let host = self.ram.host_ptr(output, size).ok_or(
            carrick_mmu_core::aarch64::PageTableError::UnresolvedArena(output),
        )?;
        // SAFETY: `host_ptr` proved the range is a live guest RAM window.
        unsafe { crate::kvm::invalidate_icache_host_range(host, size) };
        Ok(())
    }

    type AnonymousDiscard = ();
    type Vcpu = KvmVcpu;
    type KickHandle = KvmKickHandle;
    type SiblingBuilder = KvmAarch64SiblingBuilder;
    type ProcessBuilder = ();

    // ── memory windows + stage-2 ──

    fn map_stage2(
        &mut self,
        ipa: u64,
        host: *mut u8,
        len: u64,
        perms: MemPerms,
    ) -> Result<(), TrapError> {
        self.vm
            .map_memory(ipa, host, len as usize, perms)
            .map_err(os_to_trap)
    }

    // ── guest-memory access (the GuestMemory backing seam) ──

    fn read_gpa(&self, gpa: u64, len: usize) -> Result<Vec<u8>, TrapError> {
        self.ram.read(gpa, len).map_err(os_to_trap)
    }

    fn translated_read(&self, va: u64, ipa: u64, length: usize) -> Result<Vec<u8>, MemoryError> {
        // PROT_NONE was gated on the guest VA in the engine's default
        // `read_bytes`; here we do the IPA-translated single-region lookup so a
        // `repoint_private` overlay / high-VA alias resolves to the page the
        // guest's OWN EL0 accesses hit — NOT the stale shared-aperture backing the
        // VA still covers. Identity VAs: ipa==va (skips the walk). The copy stays
        // glue.
        let host = self
            .ram
            .safe_access_translated_raw(va, ipa, length)
            .map_err(|e| {
                mem_debug("read", &self.ram, ipa, length);
                e.map_to_memory_error(va, length)
            })?;
        let mut out = vec![0u8; length];
        // SAFETY: `safe_access` proved [va, va+length) ⊆ one window, so `host`
        // points at `length` readable bytes of that window's backing.
        unsafe {
            std::ptr::copy_nonoverlapping(host, out.as_mut_ptr(), length);
        }
        Ok(out)
    }

    fn translated_write(&mut self, va: u64, ipa: u64, bytes: &[u8]) -> Result<(), MemoryError> {
        let length = bytes.len();
        // PROT_NONE gated on the guest VA in the engine's default `write_bytes`;
        // backing lookup on the translated IPA (see `translated_read`). For a
        // `repoint_private` overlay the syscall write lands in the PRIVATE overlay
        // backing the guest reads, not the shared aperture.
        let host = self
            .ram
            .safe_access_translated_raw(va, ipa, length)
            .map_err(|e| {
                mem_debug("write", &self.ram, ipa, length);
                e.map_to_memory_error(va, length)
            })?;
        // SAFETY: `safe_access` proved [va, va+length) ⊆ one window, so `host`
        // points at `length` writable bytes of that window's backing.
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), host, length);
        }
        Ok(())
    }

    fn protections(&self) -> Option<carrick_guest_mem::LegacyProtectionRead<'_>> {
        // The PROT_NONE set the shared default `read_bytes`/`write_bytes` gate on
        // (keyed on the guest VA). KVM's per-window set lives in `GuestRam`; the
        // engine reads it through here so a sibling thread's `mprotect` is seen.
        Some(carrick_guest_mem::LegacyProtectionRead::borrowed(
            self.ram.protections_ref(),
        ))
    }

    fn set_no_access(&mut self, address: u64, len: usize, no_access: bool) {
        self.ram.set_no_access(address, len, no_access);
    }

    fn zero_backing(&mut self, address: u64, len: usize) -> Result<(), MemoryError> {
        // Streamed in fixed chunks (no `len`-sized temp); `write_gpa` bypasses the
        // writability gate, which scrubbing a reused PROT_NONE / unmapped region needs.
        zero_range_chunked(address, len, |addr, bytes| {
            self.ram
                .write_gpa(addr, bytes)
                .map_err(|_| MemoryError::OutOfBounds {
                    address: addr,
                    length: bytes.len(),
                })
        })
    }

    fn shared_futex_location(&self, backing_gpa: Gpa) -> Option<SharedFutexLocation> {
        self.ram
            .shared_futex_host_addr(backing_gpa.raw(), 4)
            .map(|word| SharedFutexLocation::Direct {
                word: HostVa::new(word),
                waiter_key: word,
            })
    }

    fn add_alias(
        &mut self,
        va: u64,
        ipa: u64,
        len: u64,
        payload: &[u8],
        backing: HostAliasBacking,
    ) -> Result<(u64, bool), TrapError> {
        use crate::guest_setup::{KVM_ALIAS_GPA_BASE, KVM_ALIAS_GPA_SIZE};
        use carrick_mem::memory::LINUX_HIGH_VA_THRESHOLD;
        // KVM IGNORES the dispatcher's `ipa` (HVF-shaped: a low IPA at 96 GiB that
        // sits INSIDE KVM's single low-window slot, so it can't be a fresh slot).
        let _ = ipa;
        // Derive the alias GPA deterministically from the guest VA, inside the free
        // <1 TiB arena (the 40-bit nested-KVM IPA limit). The dispatcher's alias
        // VAs span [1 TiB, 1 TiB + 64 GiB), so the offset always lands in-arena; a
        // guest-FIXED VA outside that span (e.g. Rosetta amd64 mapping at 128 TiB)
        // is not yet supported on KVM — fail clearly rather than corrupt memory.
        let off = va
            .checked_sub(LINUX_HIGH_VA_THRESHOLD)
            .filter(|&o| o < KVM_ALIAS_GPA_SIZE)
            .ok_or_else(|| {
                TrapError::Hypervisor(format!(
                    "KVM map_host_alias: VA 0x{va:x} outside the alias arena \
                     [1 TiB, 1 TiB+64 GiB) — guest-fixed high-VA / Rosetta unsupported on KVM"
                ))
            })?;
        let gpa = KVM_ALIAS_GPA_BASE + off;
        let writable = crate::guest_setup::alias_leaf_writable(&backing);
        // mmap the host backing + register a live KVM slot at `gpa`, tracked in
        // GuestRam keyed by `va` (so the syscall read/write path resolves it).
        self.ram
            .add_alias(&mut self.vm, va, gpa, len, payload, backing)
            .map_err(os_to_trap)?;
        Ok((gpa, writable))
    }

    // ── vCPU lifecycle ──

    fn add_vcpu(&mut self) -> Result<Self::Vcpu, TrapError> {
        self.vm.add_vcpu().map_err(os_to_trap)
    }

    fn execve_rebuild(
        &mut self,
        vcpu: &mut Self::Vcpu,
        new_image: &AddressSpace,
    ) -> Result<(), TrapError> {
        if let Some(ptr) = self.ram.host_ptr(
            carrick_el1_abi::EL1_ZONE_BASE,
            core::mem::size_of::<carrick_el1_abi::ZoneTables>(),
        ) {
            // SAFETY: the stopped predecessor owns its aligned retained zone.
            let prior = unsafe { &*ptr.cast::<carrick_el1_abi::ZoneTables>() }
                .carrier_capabilities()
                .ok_or_else(|| {
                    TrapError::Hypervisor(
                        "KVM ARM predecessor carrier facts missing at exec".into(),
                    )
                })?;
            if prior != self.capabilities {
                return Err(TrapError::Hypervisor(
                    "KVM ARM predecessor carrier facts conflict at exec".into(),
                ));
            }
        }
        // In-place image replacement on the LIVE VM (no teardown, unlike HVF which
        // rebuilds the VM). Mirrors the HVF structure: build the new layout up
        // front, remap the slots, reprogram the registers.
        //
        // 1. Build the new image's guest RAM (fresh host mmaps + image segments +
        //    the EL0 trampoline / stage-1 identity tables / EL1 sentinel vector)
        //    FIRST, so any image/window error surfaces BEFORE we tear down the live
        //    slots (Linux execve semantics: on failure the caller keeps running its
        //    old image). `build_for_image` refuses any window that would back the
        //    unmapped SENTINEL_GPA, so the sentinel hole stays a stage-2 MMIO fault.
        let new_ram = GuestRam::build_for_image(new_image).map_err(os_to_trap)?;
        publish_carrier_facts(
            new_image,
            &new_ram,
            &self.topology,
            self.capabilities.counter_frequency(),
            Some(self.capabilities),
        )?;

        // 2. Unregister EVERY currently-registered KVM memory slot on the LIVE VM
        //    (`KVM_SET_USER_MEMORY_REGION` with memory_size = 0). Slot ids are dense
        //    from 0 (the shared allocator never recycles and failures are fatal), so
        //    `0..slot_count()` is the complete live set — including any alias slot a
        //    SIBLING thread registered post-spawn, which this engine's
        //    `ram.window_count()` would UNDERCOUNT (the sibling's window lives only
        //    in its own GuestRam view). Linux execve destroys all threads' mappings;
        //    a stale alias slot would collide with a re-issued id after the counter
        //    resets below.
        let old_slot_count = self.vm.slot_count();
        for slot in 0..old_slot_count {
            self.vm.unmap_memory_slot(slot).map_err(os_to_trap)?;
        }
        // Reset the slot allocator so the new windows re-register from slot 0 (same
        // ids/order a fresh VM would use), then publish them on the LIVE VM. The
        // SENTINEL_GPA hole stays unmapped.
        self.vm.reset_slot_counter();
        for (base, host, len) in new_ram.slot_windows() {
            self.vm
                .map_memory(base, host, len, MemPerms::ReadWriteExec)
                .map_err(os_to_trap)?;
        }

        // 3. Swap in the new RAM. The OLD GuestRam drops here, `munmap`ing its host
        //    windows — safe because their KVM slots were just deleted, so no live
        //    vCPU references them. `no_access` is dropped with it: execve replaces
        //    the address space, so any prior PROT_NONE ranges are gone.
        self.ram = new_ram;

        // 4. Reprogram the system + core registers for the new image (MAIR=0xFF,
        //    TCR bootstrap, TTBR0/1 = LINUX_PAGE_TABLES_BASE, SCTLR, CPACR,
        //    VBAR = LINUX_EL1_VECTORS_BASE, TPIDR_EL0 = 0, PSTATE/SPSR/ELR/PC + SP
        //    from the new image's entry/initial stack). Reuses the SAME builder
        //    bring-up uses, so the sysreg values cannot drift between the two paths.
        program_sysregs(vcpu, new_image).map_err(os_to_trap)?;
        // Re-calibrate the vDSO clock for the new image's vvar (same vCPU, so
        // CNTKCTL is still set; best-effort like bring_up).
        let _ = populate_vdso_vvar(vcpu, &mut self.ram);

        // 5. Zero x0..x30. Linux's execve contract starts the new program with all
        //    GPRs clear (except SP/PC, set by `program_sysregs`). Without this the
        //    new image's _start inherits the old image's x8, which can decode as a
        //    bogus syscall number on its first `svc`. (`program_sysregs`
        //    deliberately leaves the GPRs to us — it sets only SP/PC/PSTATE.)
        for n in 0..=30u32 {
            HvVcpu::set_reg(vcpu, Reg::X(n), 0).map_err(os_to_trap)?;
        }
        Ok(())
    }

    // ── threaded sibling lifecycle ──

    fn kick_handle(&self) -> Self::KickHandle {
        // Built on (and returning) the CURRENT vCPU thread's pthread id, so a
        // cross-thread `pthread_kill(tid, SIGRTMIN)` forces this vCPU out of
        // KVM_RUN. (The shared loop calls this on the owning vCPU thread.)
        KvmKickHandle::for_current_thread()
    }

    fn build_sibling_builder(
        &self,
        // KVM's sibling shares the parent VM (Arc handle) + window descriptors, so it
        // needs neither the parent vCPU (it does not snapshot here — the engine seeds
        // the neutral snapshot) nor the `clone` deltas. Both ignored.
        _vcpu: &Self::Vcpu,
        _entry: GuestEntryRegs,
    ) -> Result<Self::SiblingBuilder, TrapError> {
        // Snapshot the parent vCPU is the engine's job (it owns the vcpu); here we
        // only need the SAME VM (Arc<VmFd>) + the parent's window descriptors so the
        // sibling vCPU runs in the SAME address space on the SAME VM. The engine
        // seeds the snapshot for the new thread and carries it in its own
        // `Aarch64SiblingSpec`.
        Ok(KvmAarch64SiblingBuilder {
            vm: self.vm.vm_handle(),
            windows: self.ram.shared_windows(),
            protections: self.ram.shared_protections(),
            capabilities: self.capabilities,
            topology: self.topology,
            // Reserve the sibling's VCPU_LIVE slot NOW — this runs while the parent
            // is suspended at the trapped clone, BEFORE the guest can race ahead
            // into execve, closing the materialization blind window (9/60
            // multithreaded-execv iterations EFAULT'd without it).
            ticket: VcpuLiveTicket::acquire(),
        })
    }

    fn materialize_sibling(builder: Self::SiblingBuilder) -> Result<(Self, Self::Vcpu), TrapError> {
        // Create a NEW vCPU on the SAME VM (siblings share all slots — no
        // re-registration, unlike the fork child which rebuilds a fresh VM).
        let vm = KvmVm::from_shared_vm(builder.vm);
        let vcpu = vm.add_sibling_vcpu().map_err(os_to_trap)?;
        // The vcpu now exists: transfer the spec's reserved VCPU_LIVE slot to it
        // (KvmVcpu::drop owns the decrement from here on). Consume BEFORE the
        // engine's (fallible) restore — if restore fails, the dropped vcpu does the
        // single decrement; consuming later would double-count the error path
        // (ticket Drop + vcpu Drop).
        builder.ticket.consume();
        // A NON-OWNING view over the parent's host windows: the sibling reads/writes
        // syscall buffers through the SAME backing but NEVER munmaps it (the owning
        // parent frees it at process exit). It SHARES the parent's PROT_NONE
        // bookkeeping so cross-thread mprotect is coherent.
        let ram = GuestRam::from_shared_windows(builder.windows, Arc::clone(&builder.protections));
        Ok((
            Self {
                vm,
                ram,
                capabilities: builder.capabilities,
                topology: builder.topology,
            },
            vcpu,
        ))
    }

    fn set_guest_sp(&self, vcpu: &Self::Vcpu, sp: u64) -> Result<(), TrapError> {
        // SP_EL0 is `Reg::Sp` (the EL0/user stack), NOT a sysreg. `&self` write via
        // the shared (`&self`) KVM_SET_ONE_REG path.
        vcpu.set_reg_shared(Reg::Sp, sp).map_err(os_to_trap)
    }

    fn fresh_fork_kicker(&self) -> Arc<dyn VcpuRegistry> {
        // CHILD side of a guest fork: libc::fork replicated only the calling thread,
        // so the child drops the parent's kicker and starts over with an empty one
        // (no phantom siblings). The child rebuilds its private-futex backend via
        // the PlatformFutexFactory in the run loop.
        Arc::new(KvmKicker::new())
    }

    // process_exit_cleanup / handle_memory_exit keep their trait
    // defaults: KVM's RAM is released by the OS on `_exit`, siblings share one VM
    // (no lazy-alias re-map), and this backend does not reclaim.
}

/// The `Send` payload `build_sibling_builder` hands to a freshly spawned host
/// thread, which `materialize_sibling` turns into a sibling `(VM, vCPU)` pair on
/// the SAME VM. It carries a SHARED handle to the parent's VM (`Arc<VmFd>`) plus
/// the parent's window descriptors so the new vCPU runs in the SAME guest address
/// space on the SAME VM. Unlike the `fork` child, NO new VM is built and NO memory
/// is re-registered — the sibling shares every slot by construction. The seeded
/// register snapshot lives in the engine's `Aarch64SiblingSpec`, NOT here.
pub struct KvmAarch64SiblingBuilder {
    /// Shared handle to the SAME VM the parent runs on — the `VmFd` AND the shared
    /// vcpu-id allocator, so the sibling's `KVM_CREATE_VCPU` draws a UNIQUE id (1,
    /// 2, 3, …) instead of colliding with the main vCPU's id 0.
    vm: SharedVmHandle,
    /// `Send`-safe descriptors of the parent's host windows (raw `*mut u8` carried
    /// as `usize`; same VA in the sibling thread — no fork). The sibling builds a
    /// NON-OWNING `GuestRam` view over these.
    windows: carrick_x86_cpl0_host::guest_ram::SharedWindows,
    /// The parent's PROT_NONE bookkeeping, SHARED (Arc clone) so the sibling's
    /// syscall-path access checks observe the parent's (and every sibling's)
    /// `mprotect(PROT_NONE)`. Carried into the sibling's `GuestRam`.
    protections: Arc<MemoryProtections>,
    capabilities: carrick_guest_arch::carrier_capabilities::CarrierCapabilities,
    topology: carrick_hal::carrier::CarrierTopology<KvmArmCarrier>,
    /// The sibling's reserved `VCPU_LIVE` slot, acquired HERE (synchronously with
    /// the trapped clone) so the execve drain can see the sibling before its host
    /// thread constructs a vCPU. Consumed at materialization; dropped-unmaterialized
    /// releases it.
    ticket: VcpuLiveTicket,
}

// SAFETY: the builder carries the shared `VmFd` handle (Send + Sync), the
// `Send`-safe window descriptors (raw pointers as usize, valid in every thread),
// the `Arc<MemoryProtections>` (Send + Sync), and the VCPU_LIVE ticket. Moving it
// to the spawned sibling thread is sound. Mirrors `unsafe impl Send for
// KvmSiblingSpec`.
unsafe impl Send for KvmAarch64SiblingBuilder {}

#[cfg(test)]
mod execve_tests {
    //! `execve_into` (+ fork/inject/alias) unit tests. These build a REAL
    //! `KvmAarch64Engine` (needing `/dev/kvm`) and assert post-execve / post-inject
    //! vCPU state directly — no full guest run. They therefore execute only where
    //! `/dev/kvm` is present (the lima L2 lane / a native aarch64 Linux host); on
    //! a host without KVM they SKIP (the crate itself is `cfg(target_os =
    //! "linux")`, so macOS never compiles them). They now drive the SHARED engine
    //! via its public API (accessors + the `*_for_test` setters) rather than the
    //! private fields the old hand-rolled engine exposed.
    use carrick_aarch64::Aarch64Vcpu;
    use carrick_hal::{
        GuestVmBackend as _, HostAliasBacking, HostAliasSharing, Reg, RegAccess, SyscallTrap,
    };
    use carrick_mem::memory::{AddressSpace, LINUX_EL1_VECTORS_BASE, LINUX_PAGE_TABLES_BASE};
    use std::os::fd::FromRawFd;

    use super::{KvmAarch64Engine, bring_up};

    // Two freestanding static aarch64 ELFs committed under fixtures/: the
    // fork-wait4 driver (initial image) and the exit0 execve target (new image).
    // Both are valid ELFs `AddressSpace::load_elf_bytes` can parse.
    const INITIAL_ELF: &[u8] = include_bytes!("../fixtures/fork-wait4/fork-wait4");
    const TARGET_ELF: &[u8] = include_bytes!("../fixtures/exec-target-exit0/exec-target-exit0");

    /// True when `/dev/kvm` is usable; tests SKIP (return early) otherwise so the
    /// suite is green on KVM-less hosts. The KVM gate (`just test-kvm`) sets
    /// `CARRICK_REQUIRE_KVM=1`, under which a missing device FAILS.
    fn kvm_available() -> bool {
        carrick_test_support::kvm_host::usable_or_skip()
    }

    fn engine_for(bytes: &[u8]) -> KvmAarch64Engine {
        let image = AddressSpace::load_elf_bytes(bytes).expect("load test ELF");
        bring_up(&image).expect("bring up test engine")
    }

    /// The carrier record a booted engine's zone retains. Asserts the online
    /// mask the ring's `sched_getaffinity` reads is the stamped CPU count.
    fn stamped_carrier_facts(
        engine: &KvmAarch64Engine,
    ) -> carrick_guest_arch::carrier_capabilities::CarrierCapabilities {
        let ptr = engine
            .backend()
            .host_ptr(
                carrick_el1_abi::EL1_ZONE_BASE,
                core::mem::size_of::<carrick_el1_abi::ZoneTables>(),
            )
            .expect("retained EL1 zone");
        // SAFETY: the calling test owns the stopped VM's aligned EL1 zone.
        let zone = unsafe { &*ptr.cast::<carrick_el1_abi::ZoneTables>() };
        let record = zone
            .carrier_capabilities()
            .expect("carrier facts before guest entry");
        assert_eq!(
            zone.carrier_affinity_mask(),
            Some(u64::MAX >> (64 - record.cpu_count().get().get())),
            "the production boot or exec must publish the stamped online mask"
        );
        record
    }

    /// Re-run the calling test alone in a child with `exposed` CPUs. Returns
    /// `true` in the parent, once the child has passed.
    fn isolated_with_exposure(marker: &str, exposed: &str) -> bool {
        if std::env::var(marker).as_deref() == Ok("1") {
            return false;
        }
        let current = std::thread::current();
        let name = current.name().expect("named test thread");
        let status = std::process::Command::new("timeout")
            .arg("30")
            .arg(std::env::current_exe().expect("test executable"))
            .args(["--exact", name, "--nocapture"])
            .env(marker, "1")
            .env("RUST_TEST_THREADS", "1")
            .env("CARRICK_EXPOSED_CPUS", exposed)
            .status()
            .expect("isolated KVM ARM topology witness");
        assert!(status.success(), "KVM ARM topology witness: {status}");
        true
    }

    /// The KVM ARM row of the #3592 multi-CPU publication witness: a
    /// production EL1 boot with three exposed CPUs stamps three and publishes
    /// the three-CPU online mask before guest entry (the engine is still
    /// stopped when the test reads its zone). That
    /// mask is the one the ring's `sched_getaffinity` answers from. The guest
    /// call itself is witnessed on the soft carrier
    /// (`soft_topology.rs`): this backend has no kernel runtime on Linux
    /// arm64 to admit the process the ring call needs.
    #[test]
    fn kvm_el1_boot_publishes_a_three_cpu_stamped_topology() {
        if !kvm_available() {
            eprintln!("SKIP kvm_el1_boot_publishes_a_three_cpu_stamped_topology: no /dev/kvm");
            return;
        }
        if isolated_with_exposure("CARRICK_KVM_ARM_THREE_CPU_CHILD", "3") {
            return;
        }
        let image = AddressSpace::load_elf_bytes(INITIAL_ELF)
            .expect("load initial ELF")
            .with_el1_region()
            .expect("install EL1 image");
        let engine = bring_up(&image).expect("production KVM EL1 boot");
        let record = stamped_carrier_facts(&engine);
        assert_eq!(record.cpu_count().get().get(), 3);
        assert_eq!(record.vcpu_budget().get().get(), 3);
        let ptr = engine
            .backend()
            .host_ptr(
                carrick_el1_abi::EL1_ZONE_BASE,
                core::mem::size_of::<carrick_el1_abi::ZoneTables>(),
            )
            .expect("retained EL1 zone");
        // SAFETY: this test owns the stopped VM's aligned EL1 zone.
        let zone = unsafe { &*ptr.cast::<carrick_el1_abi::ZoneTables>() };
        assert_eq!(zone.carrier_cpu_count(), Some(3));
        assert_eq!(zone.carrier_affinity_mask(), Some(0b111));
    }

    #[test]
    fn kvm_el1_boot_and_exec_keep_the_carrier_record() {
        if !kvm_available() {
            eprintln!("SKIP kvm_el1_boot_and_exec_keep_the_carrier_record: no /dev/kvm");
            return;
        }
        if isolated_with_exposure("CARRICK_KVM_ARM_TOPOLOGY_CHILD", "1") {
            return;
        }
        let image = AddressSpace::load_elf_bytes(INITIAL_ELF)
            .expect("load initial ELF")
            .with_el1_region()
            .expect("install EL1 image");
        let mut engine = bring_up(&image).expect("production KVM EL1 boot");
        let facts = stamped_carrier_facts;
        let before = facts(&engine);
        assert_eq!(before.cpu_count().get().get(), 1);
        assert_eq!(
            before.executors(),
            carrick_el1_abi::ThreadExecutors::Siblings
        );
        let successor = AddressSpace::load_elf_bytes(TARGET_ELF)
            .expect("load successor ELF")
            .with_el1_region()
            .expect("install successor EL1 image");
        // SAFETY: this exact-test child has one libtest worker; the stopped
        // KVM engine and image loaders have not started host threads.
        unsafe { std::env::set_var("CARRICK_EXPOSED_CPUS", "2") };
        engine.execve_into(&successor).expect("production KVM exec");
        assert_eq!(
            facts(&engine),
            before,
            "exec preserves immutable carrier facts"
        );
        engine
            .next_syscall()
            .expect("successor guest entry")
            .expect("successor syscall");
    }

    #[test]
    fn kvm_bare_to_el1_exec_stamps_the_new_carrier_record() {
        if !kvm_available() {
            return;
        }
        let mut engine = engine_for(INITIAL_ELF);
        let successor = AddressSpace::load_elf_bytes(TARGET_ELF)
            .expect("load successor ELF")
            .with_el1_region()
            .expect("install successor EL1 image");
        engine.execve_into(&successor).expect("bare-to-EL1 exec");
        let ptr = engine
            .backend()
            .host_ptr(
                carrick_el1_abi::EL1_ZONE_BASE,
                core::mem::size_of::<carrick_el1_abi::ZoneTables>(),
            )
            .expect("successor EL1 zone");
        // SAFETY: this test owns the stopped VM's aligned EL1 zone.
        assert!(
            unsafe { &*ptr.cast::<carrick_el1_abi::ZoneTables>() }
                .carrier_capabilities()
                .is_some()
        );
    }

    /// Like `engine_for`, but gives the guest a real Linux initial stack (8 MiB at
    /// `LINUX_STACK_TOP`) so signal-frame pushes have writable headroom. The
    /// committed freestanding fixtures (e.g. fork-wait4) deliberately set up no
    /// stack of their own.
    fn engine_for_with_stack(bytes: &[u8]) -> KvmAarch64Engine {
        let no_env: [&str; 0] = [];
        let image = AddressSpace::load_elf_bytes(bytes)
            .expect("load test ELF")
            .with_linux_initial_stack(["prog"], no_env)
            .expect("attach initial stack");
        bring_up(&image).expect("bring up test engine")
    }

    /// Read a system register off the engine's vCPU through the `Aarch64Vcpu` trait.
    fn sys(engine: &KvmAarch64Engine, r: carrick_hal::SysReg) -> u64 {
        engine.vcpu().get_sys_reg(r).expect("get_sys_reg")
    }

    /// After `execve_into`, the stage-1 MMU sysregs point at the canonical carrick
    /// page-table / vector bases and MAIR is the Normal-WB value — i.e. the new
    /// image is correctly re-bootstrapped on the LIVE vCPU.
    #[test]
    fn execve_into_reprograms_sysregs() {
        use carrick_hal::SysReg;
        if !kvm_available() {
            eprintln!("SKIP execve_into_reprograms_sysregs: no /dev/kvm");
            return;
        }
        let mut engine = engine_for(INITIAL_ELF);
        let new_image = AddressSpace::load_elf_bytes(TARGET_ELF).expect("load target ELF");
        engine.execve_into(&new_image).expect("execve_into");

        assert_eq!(
            sys(&engine, SysReg::Ttbr0),
            LINUX_PAGE_TABLES_BASE,
            "TTBR0 must point at the stage-1 identity tables"
        );
        assert_eq!(
            sys(&engine, SysReg::Ttbr1),
            LINUX_PAGE_TABLES_BASE,
            "TTBR1 shares the stage-1 root"
        );
        assert_eq!(
            sys(&engine, SysReg::Vbar),
            LINUX_EL1_VECTORS_BASE,
            "VBAR must point at the sentinel EL1 vectors"
        );
        assert_eq!(sys(&engine, SysReg::Mair), 0xFF, "MAIR slot 0 = Normal WB");
        // Stage-1 on (SCTLR_EL1.M = bit 0).
        assert_eq!(
            sys(&engine, SysReg::Sctlr) & 1,
            1,
            "SCTLR_EL1.M must be set (stage-1 MMU on)"
        );
        // execve resets the EL0 thread pointer.
        assert_eq!(
            sys(&engine, SysReg::TpidrEl0),
            0,
            "TPIDR_EL0 must be reset to 0 across execve"
        );
    }

    /// Linux execve starts the new program with x0..x30 clear. Dirty every GPR
    /// before execve and assert they are all zero afterwards.
    #[test]
    fn execve_into_clears_gprs() {
        if !kvm_available() {
            eprintln!("SKIP execve_into_clears_gprs: no /dev/kvm");
            return;
        }
        let mut engine = engine_for(INITIAL_ELF);
        for n in 0..=30u32 {
            engine
                .vcpu_mut()
                .set_reg(Reg::X(n), 0xDEAD_0000 | u64::from(n))
                .unwrap();
        }
        let new_image = AddressSpace::load_elf_bytes(TARGET_ELF).expect("load target ELF");
        engine.execve_into(&new_image).expect("execve_into");
        for n in 0..=30u32 {
            assert_eq!(
                engine.vcpu().get_reg(Reg::X(n)).unwrap(),
                0,
                "x{n} must be cleared by execve"
            );
        }
    }

    /// `is_forked_child` must survive execve (a forked-then-execve'd descendant
    /// keeps the `_exit`-without-report shutdown path).
    #[test]
    fn execve_into_preserves_is_forked_child() {
        if !kvm_available() {
            eprintln!("SKIP execve_into_preserves_is_forked_child: no /dev/kvm");
            return;
        }
        let new_image = AddressSpace::load_elf_bytes(TARGET_ELF).expect("load target ELF");

        // Case A: a NON-forked engine stays non-forked across execve.
        let mut e0 = engine_for(INITIAL_ELF);
        assert!(!e0.is_forked_child());
        e0.execve_into(&new_image)
            .expect("execve_into (non-forked)");
        assert!(
            !e0.is_forked_child(),
            "execve must not spuriously set is_forked_child"
        );

        // Case B: a forked engine stays forked across execve.
        let mut e1 = engine_for(INITIAL_ELF);
        e1.set_is_forked_child_for_test(true);
        e1.execve_into(&new_image).expect("execve_into (forked)");
        assert!(
            e1.is_forked_child(),
            "execve must preserve is_forked_child = true"
        );
    }

    /// PC after execve is the EL0 trampoline base (the vCPU restarts in EL1h and
    /// `eret`s into the new image's entry), and ELR_EL1 holds the new entry.
    #[test]
    fn execve_into_repositions_pc_to_new_entry() {
        if !kvm_available() {
            eprintln!("SKIP execve_into_repositions_pc_to_new_entry: no /dev/kvm");
            return;
        }
        use carrick_mem::memory::LINUX_EL0_TRAMPOLINE_BASE;
        let mut engine = engine_for(INITIAL_ELF);
        let new_image = AddressSpace::load_elf_bytes(TARGET_ELF).expect("load target ELF");
        let new_entry = new_image.entry();
        engine.execve_into(&new_image).expect("execve_into");
        assert_eq!(
            engine.vcpu().get_reg(Reg::Pc).unwrap(),
            LINUX_EL0_TRAMPOLINE_BASE,
            "PC must be the EL0 trampoline so the eret drops to EL0 at the new entry"
        );
        assert_eq!(
            engine.vcpu().get_reg(Reg::ElrEl1).unwrap(),
            new_entry,
            "ELR_EL1 must hold the new image's entry"
        );
    }

    #[test]
    fn kvm_fpsimd_roundtrip() {
        if !kvm_available() {
            eprintln!("SKIP kvm_fpsimd_roundtrip: no /dev/kvm");
            return;
        }
        let mut engine = engine_for(INITIAL_ELF);
        // Distinct u128 patterns into V0..V3, known u32s into FPSR/FPCR, read back.
        for n in 0..4u32 {
            let v = (0x1111_1111_0000_0000u128 << (n as u128)) | (u128::from(n) + 1);
            engine.set_vreg(n, v).unwrap();
            assert_eq!(engine.get_vreg(n).unwrap(), v, "V{n} must round-trip");
        }
        engine.set_fpsr(0x0000_0010).unwrap();
        engine.set_fpcr(0x0040_0000).unwrap();
        assert_eq!(engine.get_fpsr().unwrap(), 0x0000_0010, "FPSR round-trips");
        assert_eq!(engine.get_fpcr().unwrap(), 0x0040_0000, "FPCR round-trips");
    }

    #[test]
    fn kvm_fpsimd_snapshot_restore() {
        if !kvm_available() {
            eprintln!("SKIP kvm_fpsimd_snapshot_restore: no /dev/kvm");
            return;
        }
        let mut engine = engine_for(INITIAL_ELF);
        engine.set_vreg(0, 0xABCD_0000_0000_1234u128).unwrap();
        engine.set_fpsr(0x0000_0008).unwrap();
        let snap = engine.vcpu().snapshot().unwrap();
        assert_eq!(
            snap.vregs[0], 0xABCD_0000_0000_1234u128,
            "snapshot captures V0"
        );
        assert_eq!(snap.fpsr, 0x0000_0008, "snapshot captures FPSR");
        // Trash live state, then restore from the snapshot.
        engine.set_vreg(0, 0).unwrap();
        engine.set_fpsr(0).unwrap();
        engine.vcpu_mut().restore(&snap).unwrap();
        assert_eq!(
            engine.get_vreg(0).unwrap(),
            0xABCD_0000_0000_1234u128,
            "restore recovers V0"
        );
        assert_eq!(
            engine.get_fpsr().unwrap(),
            0x0000_0008,
            "restore recovers FPSR"
        );
    }

    #[test]
    fn kvm_orig_x0_and_nr_captured_on_syscall() {
        if !kvm_available() {
            eprintln!("SKIP kvm_orig_x0_and_nr_captured_on_syscall: no /dev/kvm");
            return;
        }
        let mut engine = engine_for(INITIAL_ELF);
        let frame = engine
            .next_syscall()
            .expect("run to first svc")
            .expect("a syscall frame");
        assert_eq!(
            engine.last_syscall_orig_x0(),
            frame.args[0],
            "orig_x0 latched from frame x0"
        );
        assert_eq!(
            engine.last_syscall_nr(),
            Some(frame.number.raw()),
            "last_syscall_nr latched from frame x8"
        );
    }

    #[test]
    fn kvm_tracking_fields_reset_across_execve() {
        if !kvm_available() {
            eprintln!("SKIP kvm_tracking_fields_reset_across_execve: no /dev/kvm");
            return;
        }
        let mut engine = engine_for(INITIAL_ELF);
        engine.set_last_fault_esr_for_test(0xDEAD);
        engine.set_last_syscall_for_test(Some(99), 0xBEEF);
        let new_image = AddressSpace::load_elf_bytes(TARGET_ELF).expect("load target ELF");
        engine.execve_into(&new_image).expect("execve_into");
        assert_eq!(engine.last_fault_esr(), 0, "fault_esr reset across execve");
        assert_eq!(
            engine.last_syscall_orig_x0(),
            0,
            "orig_x0 reset across execve"
        );
        assert_eq!(
            engine.last_syscall_nr(),
            None,
            "last_syscall_nr reset across execve"
        );
    }

    #[test]
    fn kvm_inject_signal_redirects_to_handler() {
        if !kvm_available() {
            eprintln!("SKIP kvm_inject_signal_redirects_to_handler: no /dev/kvm");
            return;
        }
        let mut engine = engine_for_with_stack(INITIAL_ELF);
        // Run to the guest's first svc so the engine is in a post-syscall state
        // (ELR_EL1 = svc+4, SPSR_EL1 = EL0t, tracking fields populated).
        engine
            .next_syscall()
            .expect("first svc")
            .expect("a syscall frame");

        let handler = 0x4_0000u64;
        let sp_before = engine.get_reg(Reg::Sp).unwrap();
        engine
            .inject_signal(carrick_hal::SignalInjection {
                signum: libc::SIGUSR1,
                handler,
                sa_restorer: 0,
                pending_syscall_retval: None,
                interrupted_pc: None,
                altstack: None,
                saved_sigmask: 0,
                fault_siginfo: None,
                queued_siginfo: None,
                restart_syscall: false,
            })
            .expect("inject_signal");

        // Syscall path (interrupted_pc = None) redirects ELR_EL1, not live PC.
        assert_eq!(
            engine.get_reg(Reg::ElrEl1).unwrap(),
            handler,
            "handler entry on ELR_EL1"
        );
        assert_eq!(
            engine.get_reg(Reg::X(0)).unwrap(),
            libc::SIGUSR1 as u64,
            "x0 = signum"
        );
        assert!(
            engine.get_reg(Reg::Sp).unwrap() < sp_before,
            "frame pushed: SP_EL0 moved down"
        );
    }

    #[test]
    fn kvm_inject_then_restore_roundtrips() {
        if !kvm_available() {
            eprintln!("SKIP kvm_inject_then_restore_roundtrips: no /dev/kvm");
            return;
        }
        let mut engine = engine_for_with_stack(INITIAL_ELF);
        engine
            .next_syscall()
            .expect("first svc")
            .expect("a syscall frame");

        let saved_elr = engine.get_reg(Reg::ElrEl1).unwrap(); // pre-signal resume PC
        let saved_sp = engine.get_reg(Reg::Sp).unwrap();
        engine.set_vreg(0, 0x0BAD_F00D_0000_1234u128).unwrap();
        let v0_before = engine.get_vreg(0).unwrap();
        let sigmask = 0x0000_0000_0000_FF00u64;

        engine
            .inject_signal(carrick_hal::SignalInjection {
                signum: libc::SIGUSR1,
                handler: 0x4_0000,
                sa_restorer: 0,
                pending_syscall_retval: None,
                interrupted_pc: None,
                altstack: None,
                saved_sigmask: sigmask,
                fault_siginfo: None,
                queued_siginfo: None,
                restart_syscall: false,
            })
            .expect("inject_signal");
        // Simulate the handler clobbering V0 before rt_sigreturn.
        engine.set_vreg(0, 0).unwrap();

        let got_mask = engine
            .restore_from_sigframe()
            .expect("restore_from_sigframe");
        assert_eq!(
            got_mask, sigmask,
            "restore returns the SAVED SIGMASK (not saved_pc)"
        );
        assert_eq!(
            engine.get_reg(Reg::ElrEl1).unwrap(),
            saved_elr,
            "resume PC restored"
        );
        assert_eq!(
            engine.get_reg(Reg::Sp).unwrap(),
            saved_sp,
            "SP_EL0 restored"
        );
        assert_eq!(
            engine.get_vreg(0).unwrap(),
            v0_before,
            "V0 restored from the frame"
        );
    }

    /// `map_host_alias` with `file=None` (a high-VA anonymous alias) seeds the
    /// payload into a fresh KVM-backed window and the syscall read-path resolves
    /// the high alias VA back to it (proving the VA-keyed window + the live slot).
    #[test]
    fn kvm_map_host_alias_anon_roundtrips() {
        use carrick_guest_mem::{Gpa, GuestMemory, GuestVa};
        use carrick_mem::memory::LINUX_HIGH_VA_THRESHOLD;
        if !kvm_available() {
            eprintln!("SKIP kvm_map_host_alias_anon_roundtrips: no /dev/kvm");
            return;
        }
        let mut engine = engine_for(INITIAL_ELF);
        // 2 MiB into the alias VA span (2 MiB-aligned -> map_aliased block path).
        let va = LINUX_HIGH_VA_THRESHOLD + 0x20_0000;
        let payload = b"carrick alias payload".to_vec();
        let _published = engine
            .map_host_alias(
                GuestVa::new(va),
                Gpa::new(0),
                0x1000,
                &payload,
                HostAliasBacking::Anonymous {
                    sharing: HostAliasSharing::Private,
                },
            )
            .expect("map_host_alias anon");
        let got = engine.read_bytes(va, payload.len()).expect("read alias VA");
        assert_eq!(
            got, payload,
            "read_bytes at the alias VA returns the payload"
        );
    }

    /// `map_host_alias` with a shared file backing maps a host fd MAP_SHARED; the
    /// alias VA reads back the file's bytes (the MAP_SHARED-file coherence path).
    #[test]
    fn kvm_map_host_alias_file_roundtrips() {
        use carrick_guest_mem::{Gpa, GuestMemory, GuestVa};
        use carrick_mem::memory::LINUX_HIGH_VA_THRESHOLD;
        if !kvm_available() {
            eprintln!("SKIP kvm_map_host_alias_file_roundtrips: no /dev/kvm");
            return;
        }
        let mut engine = engine_for(INITIAL_ELF);
        let content = b"file-backed alias via MAP_SHARED";
        // An anonymous host file (memfd) with known content.
        let fd = unsafe { libc::memfd_create(c"carrick-alias".as_ptr(), 0) };
        assert!(fd >= 0, "memfd_create");
        assert_eq!(unsafe { libc::ftruncate(fd, 0x1000) }, 0, "ftruncate");
        let n = unsafe { libc::pwrite(fd, content.as_ptr().cast(), content.len(), 0) };
        assert_eq!(n, content.len() as isize, "pwrite");
        // map_host_alias closes the fd it receives, so hand it a dup.
        let dup = unsafe { libc::dup(fd) };
        assert!(dup >= 0, "dup");
        let va = LINUX_HIGH_VA_THRESHOLD + 0x40_0000;
        let _published = engine
            .map_host_alias(
                GuestVa::new(va),
                Gpa::new(0),
                0x1000,
                &[],
                HostAliasBacking::File {
                    // SAFETY: `dup` is a fresh descriptor owned by this test and
                    // handed to the engine exactly once.
                    fd: carrick_hal::HostAliasOwnedFd::new(unsafe {
                        std::os::fd::OwnedFd::from_raw_fd(dup)
                    }),
                    offset: 0,
                    host_prot: libc::PROT_READ | libc::PROT_WRITE,
                    sharing: HostAliasSharing::Shared,
                },
            )
            .expect("map_host_alias file");
        let got = engine
            .read_bytes(va, content.len())
            .expect("read file alias VA");
        assert_eq!(
            got, content,
            "read_bytes at the file-alias VA returns the file content"
        );
        unsafe { libc::close(fd) };
    }

    /// A guest-FIXED VA outside the 64 GiB alias arena (e.g. the Rosetta 128 TiB
    /// range) is rejected with an error, NOT silently mapped to a colliding GPA.
    #[test]
    fn kvm_map_host_alias_rejects_out_of_arena_va() {
        use carrick_guest_mem::{Gpa, GuestVa};
        use carrick_mem::memory::LINUX_HIGH_VA_THRESHOLD;
        if !kvm_available() {
            eprintln!("SKIP kvm_map_host_alias_rejects_out_of_arena_va: no /dev/kvm");
            return;
        }
        let mut engine = engine_for(INITIAL_ELF);
        // 1 TiB + ~6.4 TiB: well past the 64 GiB arena.
        let va = LINUX_HIGH_VA_THRESHOLD + 0x10_0000_0000u64 * 100;
        let r = engine.map_host_alias(
            GuestVa::new(va),
            Gpa::new(0),
            0x1000,
            &[1, 2, 3],
            HostAliasBacking::Anonymous {
                sharing: HostAliasSharing::Private,
            },
        );
        assert!(
            r.is_err(),
            "a VA outside the alias arena must be rejected, not corrupt memory"
        );
    }
}
