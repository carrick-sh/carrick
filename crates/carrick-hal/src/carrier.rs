//! One measured topology and one capability stamp for every carrier backend.
use core::num::{NonZeroU8, NonZeroU32};

use carrick_guest_arch::CounterFrequency;
use carrick_guest_arch::carrier_capabilities::{
    CarrierCapabilities, CarrierCapabilitiesInit, CpuCount, ImplementedPolicies, PolicyConflict,
    ThreadExecutors, VcpuBudget,
};
pub use carrick_sched_core::CarrierCapabilitiesSlot as RawCarrierCapabilitiesSlot;

/// Rows a carrier's production paths implement. The policy fields are the
/// existing K2 implementation declaration, kept beside the backend code.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CarrierProfile {
    pub executors: ThreadExecutors,
    pub policies: ImplementedPolicies,
}

pub mod stop;

mod sealed {
    pub trait Sealed {}
}

/// The per-CPU storage compiled into one guest image, never a runtime choice.
pub trait CarrierImage: sealed::Sealed {
    const CPU_CAPACITY: NonZeroU8;
    const EXACT_POLICIES: bool;
    /// A fixed image default, if this ISA exposes virtual seats independently
    /// of the host's physical parallelism.
    const DEFAULT_EXPOSURE: Option<NonZeroU8>;
}

pub struct El1Image;
impl sealed::Sealed for El1Image {}
impl CarrierImage for El1Image {
    const CPU_CAPACITY: NonZeroU8 = NonZeroU8::new(super::MAX_GUEST_CPUS as u8).unwrap();
    const EXACT_POLICIES: bool = false;
    const DEFAULT_EXPOSURE: Option<NonZeroU8> = None;
}

pub struct Cpl0Image;
impl sealed::Sealed for Cpl0Image {}
const _: () = assert!(
    carrick_core_abi::CPL0_DEFAULT_EXPOSED_CPUS <= carrick_core_abi::CPL0_IMAGE_CPU_CAPACITY
);
impl CarrierImage for Cpl0Image {
    const CPU_CAPACITY: NonZeroU8 =
        NonZeroU8::new(carrick_core_abi::CPL0_IMAGE_CPU_CAPACITY as u8).unwrap();
    const EXACT_POLICIES: bool = true;
    const DEFAULT_EXPOSURE: Option<NonZeroU8> =
        Some(NonZeroU8::new(carrick_core_abi::CPL0_DEFAULT_EXPOSED_CPUS as u8).unwrap());
}

/// Host limits only reduce capacity. A backend cannot choose a guest count.
/// ```compile_fail,E0451
/// use carrick_hal::carrier::HostCarrierLimits;
/// let _ = HostCarrierLimits { ..panic!() };
/// ```
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostCarrierLimits {
    image_cpu_capacity: NonZeroU8,
    per_vm_vcpu_max: NonZeroU32,
}
impl HostCarrierLimits {
    pub fn new<I: CarrierImage>(per_vm_vcpu_max: NonZeroU32) -> Self {
        Self {
            image_cpu_capacity: I::CPU_CAPACITY,
            per_vm_vcpu_max,
        }
    }
}

/// Implemented by the production carrier, with measured VM capacity.
pub trait CarrierBackend {
    type Image: CarrierImage;
    const PROFILE: CarrierProfile;
    fn per_vm_vcpu_max(&self) -> NonZeroU32;
}

/// A stopped or locally staged capability slot bound to its backend owner.
/// The raw ABI storage remains in the shared zone; this brand has no wire size.
/// Safe code cannot turn an unrelated image slot into backend authority:
/// ```compile_fail,E0133
/// use carrick_hal::carrier::{CarrierBackend, CarrierCapabilitiesSlot};
/// use carrick_sched_core::CarrierCapabilitiesSlot as RawSlot;
/// fn forge<B: CarrierBackend>(raw: &RawSlot) {
///     let _ = CarrierCapabilitiesSlot::<B>::from_raw(raw);
/// }
/// ```
pub struct CarrierCapabilitiesSlot<'a, B: CarrierBackend> {
    raw: &'a RawCarrierCapabilitiesSlot,
    backend: core::marker::PhantomData<fn() -> B>,
}
impl<'a, B: CarrierBackend> CarrierCapabilitiesSlot<'a, B> {
    /// # Safety
    /// The caller must own this stopped backend's retained slot, or a local
    /// staging slot that will be copied into this backend's image.
    pub unsafe fn from_raw(raw: &'a RawCarrierCapabilitiesSlot) -> Self {
        Self {
            raw,
            backend: core::marker::PhantomData,
        }
    }
}

/// Immutable guest CPU count and executor budget for one carrier.
/// ```compile_fail,E0451
/// use carrick_hal::carrier::{CarrierBackend, CarrierTopology};
/// fn forge<B: CarrierBackend>() { let _ = CarrierTopology::<B> { ..panic!() }; }
/// ```
pub struct CarrierTopology<B: CarrierBackend> {
    cpu_count: CpuCount,
    vcpu_budget: VcpuBudget,
    backend: core::marker::PhantomData<fn() -> B>,
}
impl<B: CarrierBackend> Copy for CarrierTopology<B> {}
impl<B: CarrierBackend> Clone for CarrierTopology<B> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<B: CarrierBackend> CarrierTopology<B> {
    pub const fn cpu_count(&self) -> CpuCount {
        self.cpu_count
    }
    pub const fn vcpu_budget(&self) -> VcpuBudget {
        self.vcpu_budget
    }

    fn capabilities(&self, frequency: CounterFrequency) -> CarrierCapabilities {
        let p = B::PROFILE;
        // SAFETY: this is the only safe carrier mint. The count and budget
        // came from measured host facts, the sealed image, and host VM limit.
        unsafe {
            CarrierCapabilities::from_parts_unchecked(CarrierCapabilitiesInit {
                executors: p.executors,
                cpu_count: self.cpu_count,
                vcpu_budget: self.vcpu_budget,
                counter_frequency: frequency,
                process_fork: p.policies.process_fork,
                exec_venue: p.policies.exec_venue,
                signal_delivery: p.policies.signal_delivery,
                timer_delivery: p.policies.timer_delivery,
                job_control: p.policies.job_control,
                cow_supply: p.policies.cow_supply,
                private_file_venue: p.policies.private_file_venue,
                host_thread_birth: p.policies.host_thread_birth,
            })
        }
    }
}

/// Derive the guest's one topology answer from host facts and image capacity.
pub fn carrier_topology<B: CarrierBackend>(backend: &B) -> CarrierTopology<B> {
    let limits = HostCarrierLimits::new::<B::Image>(backend.per_vm_vcpu_max());
    let exposure = carrick_host::host_facts::explicit_cpu_exposure().unwrap_or_else(|| {
        B::Image::DEFAULT_EXPOSURE
            .map_or_else(carrick_host::host_facts::logical_cpu_count, |count| {
                usize::from(count.get())
            })
    });
    let count = exposure
        .min(super::MAX_GUEST_CPUS)
        .min(usize::from(limits.image_cpu_capacity.get()))
        .min(limits.per_vm_vcpu_max.get() as usize);
    let count = NonZeroU8::new(count as u8).unwrap_or(NonZeroU8::MIN);
    CarrierTopology {
        cpu_count: CpuCount::new(count),
        vcpu_budget: VcpuBudget::new(NonZeroU32::from(count)),
        backend: core::marker::PhantomData,
    }
}

/// A failed once-only stamp or a policy wider than the backend implements.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CapabilityConflict {
    Policy(PolicyConflict),
    AlreadyStamped,
    InvalidInheritedRecord,
}

/// Mint, admit, and stamp on the actual retained zone before guest entry.
/// A backend cannot submit a hand-built record to this entry:
/// ```compile_fail,E0308
/// use carrick_hal::carrier::{stamp_carrier_capabilities, CarrierBackend, CarrierTopology};
/// use carrick_guest_arch::{CounterFrequency, carrier_capabilities::CarrierCapabilities};
/// fn forge<B: CarrierBackend>(topology: &CarrierTopology<B>, record: &CarrierCapabilities, counter: CounterFrequency) {
///     let _ = stamp_carrier_capabilities::<B>(topology, record, counter);
/// }
/// ```
/// A topology measured for another backend cannot be stamped here:
/// ```compile_fail,E0308
/// use carrick_hal::carrier::{stamp_carrier_capabilities, CarrierBackend, CarrierCapabilitiesSlot, CarrierTopology};
/// use carrick_guest_arch::CounterFrequency;
/// fn wrong_backend<A: CarrierBackend, B: CarrierBackend>(topology: &CarrierTopology<A>, slot: &CarrierCapabilitiesSlot<'_, B>, counter: CounterFrequency) {
///     let _ = stamp_carrier_capabilities::<B>(topology, slot, counter);
/// }
/// ```
pub fn stamp_carrier_capabilities<B: CarrierBackend>(
    topology: &CarrierTopology<B>,
    slot: &CarrierCapabilitiesSlot<'_, B>,
    counter: CounterFrequency,
) -> Result<(), CapabilityConflict> {
    let record = topology.capabilities(counter);
    record
        .admit(B::PROFILE.policies)
        .map_err(CapabilityConflict::Policy)?;
    publish_record::<B>(record, slot)
}

/// Re-stamp a successor from the same carrier's retained record. Exec must not
/// sample host exposure a second time after the carrier's topology was minted.
pub fn restamp_carrier_capabilities<B: CarrierBackend>(
    record: CarrierCapabilities,
    slot: &CarrierCapabilitiesSlot<'_, B>,
) -> Result<(), CapabilityConflict> {
    if record.executors() != B::PROFILE.executors
        || record.vcpu_budget().get().get() != u32::from(record.cpu_count().get().get())
        || record.cpu_count().get().get() > B::Image::CPU_CAPACITY.get()
    {
        return Err(CapabilityConflict::InvalidInheritedRecord);
    }
    record
        .admit(B::PROFILE.policies)
        .map_err(CapabilityConflict::Policy)?;
    if B::Image::EXACT_POLICIES {
        let expected = B::PROFILE.policies;
        if record.process_fork() != expected.process_fork
            || record.exec_venue() != expected.exec_venue
            || record.signal_delivery() != expected.signal_delivery
            || record.timer_delivery() != expected.timer_delivery
            || record.job_control() != expected.job_control
            || record.cow_supply() != expected.cow_supply
            || record.private_file_venue() != expected.private_file_venue
            || record.host_thread_birth() != expected.host_thread_birth
        {
            return Err(CapabilityConflict::InvalidInheritedRecord);
        }
    }
    publish_record::<B>(record, slot)
}

fn publish_record<B: CarrierBackend>(
    record: CarrierCapabilities,
    slot: &CarrierCapabilitiesSlot<'_, B>,
) -> Result<(), CapabilityConflict> {
    match slot.raw.read() {
        // SAFETY: the HAL mint owns the stopped or local staging slot.
        None if unsafe { slot.raw.publish_carrier_capabilities_unchecked(record) } => Ok(()),
        Some(existing) if !<B::Image as CarrierImage>::EXACT_POLICIES && existing == record => {
            Ok(())
        }
        _ => Err(CapabilityConflict::AlreadyStamped),
    }
}

/// Bounds one fixture guest interval in wall-clock time. A backend supplies
/// its own: KVM arms an alarm that kicks the vCPU, the soft CPU only reports.
pub trait CarrierWatchdog {
    fn start() -> Self;
    fn during_guest<T>(&self, run: impl FnOnce() -> T) -> T;
    fn expired(&self) -> bool;
}

/// A watchdog that only reports: a soft carrier stops its guest between
/// blocks by its own block budget, so nothing has to interrupt the interval.
pub struct ReportingWatchdog {
    started: std::time::Instant,
}

impl ReportingWatchdog {
    /// The guest interval a fixture run may take before it is a deadline.
    const DEADLINE: std::time::Duration = std::time::Duration::from_secs(30);
}

impl CarrierWatchdog for ReportingWatchdog {
    fn start() -> Self {
        Self {
            started: std::time::Instant::now(),
        }
    }
    fn during_guest<T>(&self, run: impl FnOnce() -> T) -> T {
        run()
    }
    fn expired(&self) -> bool {
        self.started.elapsed() > Self::DEADLINE
    }
}

/// Why [`ArmedKick`] refused to arm or to enter.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArmRefusal {
    /// The CPU already has a live armed entry; a second arm would let the
    /// first token's drop disarm the second entry.
    AlreadyArmed,
    /// The token armed a different CPU; entering this one would run it
    /// unarmed.
    ForeignCpu,
    /// An executor lane reached its entry holding no live token.
    Unarmed,
}

/// One CPU's arm state. The CPU owns it and shares it only with its live
/// [`ArmedKick`], so a token is bound to the exact CPU instance it armed and a
/// CPU holds at most one live arm. A backend keeps one per CPU and returns it
/// from [`CarrierCpu::arm_cell`]; a wrapper returns its backend's.
///
/// It is not `Clone`, and nothing outside `carrick-hal` can read or move its
/// state, so two CPUs never share one.
pub struct ArmCell(std::sync::Arc<core::sync::atomic::AtomicBool>);

impl ArmCell {
    /// A fresh, unarmed cell for one new CPU.
    pub fn new() -> Self {
        Self(std::sync::Arc::new(core::sync::atomic::AtomicBool::new(
            false,
        )))
    }
}

impl Default for ArmCell {
    fn default() -> Self {
        Self::new()
    }
}

/// Proof that [`ArmedKick`] is the caller of a backend's
/// [`CarrierCpu::arm_run_kick`] or [`CarrierCpu::disarm_run_kick`]. Only
/// `carrick-hal` mints it, so no other crate can arm or disarm a CPU outside
/// the token, nor disarm a live token's kick before its entry. A wrapper
/// backend forwards the one it was given.
///
/// ```compile_fail,E0451
/// # use carrick_hal::carrier::KickCustody;
/// fn disarm_live<C: carrick_hal::CarrierCpu>(kick: &C::Kick) {
///     C::disarm_run_kick(kick, KickCustody { _sealed: () });
/// }
/// ```
///
/// The review's mutant B3 (#3669): disarming a live token's kick before its
/// entry, through the pre-custody signature.
///
/// ```compile_fail,E0061
/// fn disarm_before_entry<C: carrick_hal::CarrierCpu>(armed: &carrick_hal::ArmedKick<C>) {
///     C::disarm_run_kick(armed.kick());
/// }
/// ```
///
/// ```compile_fail,E0061
/// fn arm_bare<C: carrick_hal::CarrierCpu>(cpu: &mut C, kick: &C::Kick) {
///     let _ = cpu.arm_run_kick(kick);
/// }
/// ```
pub struct KickCustody {
    _sealed: (),
}

/// One verified armed entry, handed to a backend's [`CarrierCpu::run`]. Only
/// [`ArmedKick::run`] mints it, after checking that the token armed this
/// exact CPU and is still live; a wrapper backend forwards it.
///
/// ```compile_fail,E0451
/// # use carrick_hal::carrier::ArmedEntry;
/// fn enter_unarmed<C: carrick_hal::CarrierCpu>(cpu: &mut C, kick: &C::Kick) {
///     let _ = cpu.run(ArmedEntry { kick });
/// }
/// ```
pub struct ArmedEntry<'a, K> {
    kick: &'a K,
}

impl<K> ArmedEntry<'_, K> {
    /// The kick handle this entry is armed with.
    pub fn kick(&self) -> &K {
        self.kick
    }
}

/// One armed guest entry: the only way to enter a [`CarrierCpu`].
///
/// [`arm`](Self::arm) is `C::arm_run_kick` followed by a `SeqCst` fence, so a
/// kicker that publishes its reason, fences, and then kicks either is seen by
/// the caller's final check after the arm, or its kick stops the entry
/// (s3b-plan section 2.1). Dropping the token is the disarm, so every way out
/// of the entry path, the error paths included, disarms exactly once.
///
/// The token is bound to the CPU it armed through that CPU's [`ArmCell`]:
/// [`run`](Self::run) on any other CPU is refused with
/// [`ArmRefusal::ForeignCpu`], and a second arm of a CPU while a token is live
/// is refused with [`ArmRefusal::AlreadyArmed`]. A forgotten token leaves its
/// CPU armed, so the CPU refuses every later arm: it fails closed.
///
/// The token is sealed: its fields are private, it is not `Clone`, and `arm`
/// is its only constructor.
///
/// ```compile_fail,E0451
/// # use carrick_hal::carrier::ArmedKick;
/// fn forge<C: carrick_hal::CarrierCpu>(kick: C::Kick) -> ArmedKick<C> {
///     ArmedKick { kick, cell: todo!(), _cpu: core::marker::PhantomData }
/// }
/// ```
#[must_use = "dropping the token disarms the kick before the entry"]
pub struct ArmedKick<C: CarrierCpu> {
    kick: C::Kick,
    cell: std::sync::Arc<core::sync::atomic::AtomicBool>,
    _cpu: core::marker::PhantomData<fn(&mut C)>,
}

impl<C: CarrierCpu> ArmedKick<C> {
    /// Arm `kick` for `cpu`'s next guest entry, idle or loaded.
    pub fn arm(cpu: &mut C, kick: &C::Kick) -> Result<Self, crate::TrapError> {
        use core::sync::atomic::Ordering;
        let cell = std::sync::Arc::clone(&cpu.arm_cell().0);
        if cell
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(crate::TrapError::ArmedKickRefused(ArmRefusal::AlreadyArmed));
        }
        if let Err(error) = cpu.arm_run_kick(kick, KickCustody { _sealed: () }) {
            // No publication was made, so there is nothing to disarm.
            cell.store(false, Ordering::Release);
            return Err(error);
        }
        // Pairs with the kicker's fence between its publication and its kick:
        // the store (arm) to load (final check) order needs `SeqCst`.
        core::sync::atomic::fence(Ordering::SeqCst);
        Ok(Self {
            kick: kick.clone(),
            cell,
            _cpu: core::marker::PhantomData,
        })
    }

    /// Enter `cpu`, which must be the CPU this token armed.
    pub fn run(&self, cpu: &mut C) -> Result<C::Exit, crate::TrapError> {
        if !std::sync::Arc::ptr_eq(&self.cell, &cpu.arm_cell().0) {
            return Err(crate::TrapError::ArmedKickRefused(ArmRefusal::ForeignCpu));
        }
        cpu.run(ArmedEntry { kick: &self.kick })
    }

    /// The kick handle this entry is armed with.
    pub fn kick(&self) -> &C::Kick {
        &self.kick
    }
}

impl<C: CarrierCpu> Drop for ArmedKick<C> {
    fn drop(&mut self) {
        C::disarm_run_kick(&self.kick, KickCustody { _sealed: () });
        // Only after the disarm: a new arm of this CPU must not be overtaken
        // by this token's disarm.
        self.cell
            .store(false, core::sync::atomic::Ordering::Release);
    }
}

/// One carrier CPU's hardware operations, supplied by a backend before the
/// carrier's exclusive CPU custody owns it (S3a of
/// `docs/design/carrier-lifecycle-trait.md`, section 2.3).
///
/// Everything here is ISA-neutral; the ISA appears only through the
/// associated register image and register selectors. A backend implements
/// what "armed" means for its hardware: a kick delivered after
/// [`arm_run_kick`](Self::arm_run_kick) returns makes the next
/// [`run`](Self::run) return to the host before any guest user instruction
/// retires, or makes the current one exit.
///
/// The image is read and written through borrows or a host-side value; it is
/// never on an EL1 or CPL0 stack, because nothing here runs in the guest.
pub trait CarrierCpu: Send + 'static {
    /// The ISA register image the carrier installs and audits per task.
    type Image;
    /// An ISA register selector (general purpose and control registers).
    type Reg: Copy;
    /// An ISA system register selector (model-specific or segment-base state).
    type SysReg: Copy;
    type Kick: crate::VcpuKickDyn + Clone + Send + Sync + 'static;
    type Watchdog: CarrierWatchdog;
    /// What one entry returns: the ISA's exit vocabulary. An x86 carrier
    /// exits through the hypervisor's [`crate::VcpuExit`]; an AArch64 carrier
    /// returns its decoded `Aarch64Exit`, whose syscall frame and fault
    /// registers a raw syndrome would lose.
    type Exit;

    fn for_current_thread_kick() -> Self::Kick;
    fn read_image(&self) -> Result<Self::Image, crate::TrapError>;
    fn write_image(&mut self, image: &Self::Image) -> Result<(), crate::TrapError>;
    /// This CPU's arm state, which binds an [`ArmedKick`] to this instance.
    /// A backend returns the one cell it created with the CPU; a wrapper
    /// returns its backend's.
    fn arm_cell(&self) -> &ArmCell;
    /// Enter the guest. Callers enter through [`ArmedKick::run`]: only it
    /// mints the [`ArmedEntry`], after checking the token armed this CPU, so
    /// no caller can enter with its kick unarmed. The token's drop disarms.
    fn run(&mut self, entry: ArmedEntry<'_, Self::Kick>) -> Result<Self::Exit, crate::TrapError>;
    fn complete_pending_io(&mut self) -> Result<(), crate::TrapError>;
    /// Arm `kick` for the next guest entry, idle or loaded, so a kick sent
    /// between the caller's final reschedule check and entry is not lost.
    /// Only [`ArmedKick::arm`] can call it (it alone mints the
    /// [`KickCustody`]); it adds the ordering fence and owns the matching
    /// disarm.
    fn arm_run_kick(
        &mut self,
        kick: &Self::Kick,
        custody: KickCustody,
    ) -> Result<(), crate::TrapError>;
    /// Infallible and borrows no CPU, so every exit path can call it. Only
    /// the [`ArmedKick`]'s drop can call it, exactly once per arm.
    fn disarm_run_kick(kick: &Self::Kick, custody: KickCustody);
    fn physical_slot(&self) -> Option<carrick_guest_arch::CpuId>;
    fn get_reg(&self, reg: Self::Reg) -> Result<u64, crate::TrapError>;
    fn read_sys_reg(&self, reg: Self::SysReg) -> Result<u64, crate::TrapError>;
    fn write_sys_reg(&mut self, reg: Self::SysReg, value: u64) -> Result<(), crate::TrapError>;
    /// Whether the stopped physical vCPU carries an in-flight architectural
    /// event (injected/pending exception, interrupt, or NMI) or an active
    /// interrupt shadow (`STI`/`MOV SS`) that cannot survive a snapshot detach
    /// and reload (#2991). Backends whose stops only occur at clean block
    /// boundaries return `Ok(false)`.
    fn has_in_flight_event(&self) -> Result<bool, crate::TrapError> {
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use carrick_guest_arch::carrier_capabilities::{
        CowSupply, ExecVenue, JobControl, PrivateFileVenue, ProcessFork, SignalDelivery,
        TimerDelivery,
    };

    const PROFILE: CarrierProfile = CarrierProfile {
        executors: ThreadExecutors::RingScheduled,
        policies: ImplementedPolicies {
            process_fork: ProcessFork::Native,
            exec_venue: ExecVenue::Refused,
            signal_delivery: SignalDelivery::DefaultActionOnly,
            timer_delivery: TimerDelivery::Refused,
            job_control: JobControl::Refused,
            cow_supply: CowSupply::HostOnly,
            private_file_venue: PrivateFileVenue::HostEager,
            host_thread_birth: carrick_guest_arch::carrier_capabilities::HostThreadBirth::Refused,
        },
    };
    struct Cpl0;
    impl CarrierBackend for Cpl0 {
        type Image = Cpl0Image;
        const PROFILE: CarrierProfile = PROFILE;
        fn per_vm_vcpu_max(&self) -> NonZeroU32 {
            NonZeroU32::new(4).unwrap_or(NonZeroU32::MIN)
        }
    }
    struct El1;
    impl CarrierBackend for El1 {
        type Image = El1Image;
        const PROFILE: CarrierProfile = PROFILE;
        fn per_vm_vcpu_max(&self) -> NonZeroU32 {
            NonZeroU32::new(2).unwrap_or(NonZeroU32::MIN)
        }
    }

    mod armed {
        use super::super::{
            ArmCell, ArmRefusal, ArmedEntry, ArmedKick, CarrierCpu, CarrierWatchdog, KickCustody,
        };
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex};

        /// Per-test arm and disarm counts, so parallel tests never share one.
        #[derive(Clone, Default)]
        struct Counts {
            armed: Arc<AtomicUsize>,
            disarmed: Arc<AtomicUsize>,
            refuse_arm: bool,
            /// The arm count each `run` observed: entry only while armed.
            runs: Arc<Mutex<Vec<(usize, usize)>>>,
        }
        impl crate::VcpuKickDyn for Counts {
            fn kick(&self) {}
        }
        struct Watch;
        impl CarrierWatchdog for Watch {
            fn start() -> Self {
                Self
            }
            fn during_guest<T>(&self, run: impl FnOnce() -> T) -> T {
                run()
            }
            fn expired(&self) -> bool {
                false
            }
        }
        struct Cpu(Counts, ArmCell);
        impl Cpu {
            fn new(counts: &Counts) -> Self {
                Self(counts.clone(), ArmCell::new())
            }
        }
        impl CarrierCpu for Cpu {
            type Image = ();
            type Reg = ();
            type SysReg = ();
            type Kick = Counts;
            type Watchdog = Watch;
            type Exit = crate::VcpuExit;
            fn for_current_thread_kick() -> Counts {
                Counts::default()
            }
            fn read_image(&self) -> Result<(), crate::TrapError> {
                Ok(())
            }
            fn write_image(&mut self, _: &()) -> Result<(), crate::TrapError> {
                Ok(())
            }
            fn arm_cell(&self) -> &ArmCell {
                &self.1
            }
            fn run(
                &mut self,
                entry: ArmedEntry<'_, Counts>,
            ) -> Result<crate::VcpuExit, crate::TrapError> {
                let kick = entry.kick();
                if let Ok(mut runs) = self.0.runs.lock() {
                    runs.push((
                        kick.armed.load(Ordering::SeqCst),
                        kick.disarmed.load(Ordering::SeqCst),
                    ));
                }
                Err(crate::TrapError::Hypervisor("fixture entry".into()))
            }
            fn complete_pending_io(&mut self) -> Result<(), crate::TrapError> {
                Ok(())
            }
            fn arm_run_kick(
                &mut self,
                kick: &Counts,
                _: KickCustody,
            ) -> Result<(), crate::TrapError> {
                if kick.refuse_arm {
                    return Err(crate::TrapError::Hypervisor("arm refused".into()));
                }
                kick.armed.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
            fn disarm_run_kick(kick: &Counts, _: KickCustody) {
                kick.disarmed.fetch_add(1, Ordering::SeqCst);
            }
            fn physical_slot(&self) -> Option<carrick_guest_arch::CpuId> {
                None
            }
            fn get_reg(&self, _: ()) -> Result<u64, crate::TrapError> {
                Ok(0)
            }
            fn read_sys_reg(&self, _: ()) -> Result<u64, crate::TrapError> {
                Ok(0)
            }
            fn write_sys_reg(&mut self, _: (), _: u64) -> Result<(), crate::TrapError> {
                Ok(())
            }
        }

        /// The token is the arm: entry sees exactly one arm and no disarm,
        /// and the token's drop is the one disarm, error exits included.
        #[test]
        fn armed_kick_arms_once_and_its_drop_disarms_once() {
            let counts = Counts::default();
            let mut cpu = Cpu::new(&counts);
            let armed = ArmedKick::arm(&mut cpu, &counts).expect("arm");
            assert_eq!(counts.armed.load(Ordering::SeqCst), 1);
            assert_eq!(counts.disarmed.load(Ordering::SeqCst), 0);
            assert!(armed.run(&mut cpu).is_err());
            assert!(armed.run(&mut cpu).is_err());
            assert_eq!(counts.disarmed.load(Ordering::SeqCst), 0);
            drop(armed);
            assert_eq!(counts.disarmed.load(Ordering::SeqCst), 1);
            assert_eq!(
                counts
                    .runs
                    .lock()
                    .map(|runs| runs.clone())
                    .unwrap_or_default(),
                vec![(1, 0), (1, 0)]
            );
        }

        /// A refused arm yields no token, so it can neither enter nor disarm
        /// a publication it never made.
        #[test]
        fn refused_arm_mints_no_token_and_disarms_nothing() {
            let counts = Counts {
                refuse_arm: true,
                ..Counts::default()
            };
            let mut cpu = Cpu::new(&counts);
            assert!(ArmedKick::arm(&mut cpu, &counts).is_err());
            assert_eq!(counts.armed.load(Ordering::SeqCst), 0);
            assert_eq!(counts.disarmed.load(Ordering::SeqCst), 0);
            // The refusal leaves the CPU unarmed, so a later arm succeeds.
            let accepted = Counts::default();
            let armed = ArmedKick::arm(&mut cpu, &accepted).expect("arm after a refusal");
            drop(armed);
            assert_eq!(accepted.disarmed.load(Ordering::SeqCst), 1);
        }

        /// The review's probe (#3669 P0 2): a token entering a CPU it did not
        /// arm is refused before the backend runs, live or after the other
        /// CPU's token dropped.
        #[test]
        fn armed_kick_refuses_a_foreign_cpu() {
            let counts0 = Counts::default();
            let counts1 = Counts::default();
            let mut cpu0 = Cpu::new(&counts0);
            let mut cpu1 = Cpu::new(&counts1);
            let armed0 = ArmedKick::arm(&mut cpu0, &counts0).expect("arm cpu0");
            let armed1 = ArmedKick::arm(&mut cpu1, &counts1).expect("arm cpu1");
            assert!(matches!(
                armed1.run(&mut cpu0),
                Err(crate::TrapError::ArmedKickRefused(ArmRefusal::ForeignCpu))
            ));
            drop(armed0);
            assert!(matches!(
                armed1.run(&mut cpu0),
                Err(crate::TrapError::ArmedKickRefused(ArmRefusal::ForeignCpu))
            ));
            assert!(counts0.runs.lock().map(|r| r.is_empty()).unwrap_or(false));
            assert!(counts1.runs.lock().map(|r| r.is_empty()).unwrap_or(false));
            drop(armed1);
            assert_eq!(counts0.disarmed.load(Ordering::SeqCst), 1);
            assert_eq!(counts1.disarmed.load(Ordering::SeqCst), 1);
        }

        /// One live arm per CPU: a second arm is refused (its drop would
        /// otherwise disarm the first entry), and the CPU re-arms once the
        /// live token drops.
        #[test]
        fn armed_kick_refuses_a_second_live_arm() {
            let counts = Counts::default();
            let mut cpu = Cpu::new(&counts);
            let first = ArmedKick::arm(&mut cpu, &counts).expect("arm");
            assert!(matches!(
                ArmedKick::arm(&mut cpu, &counts),
                Err(crate::TrapError::ArmedKickRefused(ArmRefusal::AlreadyArmed))
            ));
            assert_eq!(counts.armed.load(Ordering::SeqCst), 1);
            assert_eq!(counts.disarmed.load(Ordering::SeqCst), 0);
            drop(first);
            let second = ArmedKick::arm(&mut cpu, &counts).expect("re-arm");
            assert!(second.run(&mut cpu).is_err());
            drop(second);
            assert_eq!(counts.armed.load(Ordering::SeqCst), 2);
            assert_eq!(counts.disarmed.load(Ordering::SeqCst), 2);
        }
    }

    #[test]
    fn image_cpu_exposure_is_the_executor_budget() {
        let topology = carrier_topology(&Cpl0);
        assert_eq!(topology.cpu_count().get().get(), 2);
        assert_eq!(topology.vcpu_budget().get().get(), 2);
    }

    #[test]
    fn cpl0_slot_stamps_once_and_retains_high_counter_bits() {
        let topology = carrier_topology(&Cpl0);
        let raw = RawCarrierCapabilitiesSlot::new();
        let slot = unsafe { CarrierCapabilitiesSlot::<Cpl0>::from_raw(&raw) };
        let counter = CounterFrequency::new(
            core::num::NonZeroU64::new(0x8000_0000_0000_0001).unwrap_or(core::num::NonZeroU64::MIN),
        );
        assert_eq!(
            stamp_carrier_capabilities::<Cpl0>(&topology, &slot, counter),
            Ok(())
        );
        let record = raw.read().expect("published record");
        assert_eq!(record.cpu_count(), topology.cpu_count());
        assert_eq!(record.vcpu_budget(), topology.vcpu_budget());
        assert_eq!(record.counter_frequency(), counter);
        assert_eq!(record.process_fork(), PROFILE.policies.process_fork);
        assert_eq!(record.exec_venue(), PROFILE.policies.exec_venue);
        assert_eq!(record.cow_supply(), PROFILE.policies.cow_supply);
        assert_eq!(
            stamp_carrier_capabilities::<Cpl0>(&topology, &slot, counter),
            Err(CapabilityConflict::AlreadyStamped),
        );
    }

    #[test]
    fn el1_same_record_is_idempotent_but_changed_counter_conflicts() {
        let topology = carrier_topology(&El1);
        let raw = RawCarrierCapabilitiesSlot::new();
        let slot = unsafe { CarrierCapabilitiesSlot::<El1>::from_raw(&raw) };
        let first = CounterFrequency::new(core::num::NonZeroU64::MIN);
        let changed = CounterFrequency::new(
            core::num::NonZeroU64::new(3).unwrap_or(core::num::NonZeroU64::MIN),
        );
        assert_eq!(
            stamp_carrier_capabilities::<El1>(&topology, &slot, first),
            Ok(())
        );
        assert_eq!(
            stamp_carrier_capabilities::<El1>(&topology, &slot, first),
            Ok(())
        );
        assert_eq!(
            stamp_carrier_capabilities::<El1>(&topology, &slot, changed),
            Err(CapabilityConflict::AlreadyStamped),
        );
    }

    #[test]
    fn cpl0_restamp_refuses_a_decoded_foreign_record() {
        let topology = carrier_topology(&Cpl0);
        let counter = CounterFrequency::new(core::num::NonZeroU64::MIN);
        let legitimate = topology.capabilities(counter);
        let raw = RawCarrierCapabilitiesSlot::new();
        let slot = unsafe { CarrierCapabilitiesSlot::<Cpl0>::from_raw(&raw) };
        // One seat past the CPL0 image's capacity, whatever that capacity is.
        let seats = u64::from(Cpl0Image::CPU_CAPACITY.get()) + 1;
        let too_many_seats = CarrierCapabilities::decode_from_wire(
            2 | (seats << 8) | (seats << 16),
            counter.raw().get(),
            legitimate.encode_policies(),
        )
        .expect("decoded foreign capacity");
        assert_eq!(
            restamp_carrier_capabilities::<Cpl0>(too_many_seats, &slot),
            Err(CapabilityConflict::InvalidInheritedRecord),
        );
        let weakened_policy = CarrierCapabilities::decode_from_wire(
            2 | (2 << 8) | (2 << 16),
            counter.raw().get(),
            legitimate.encode_policies() & !0xf,
        )
        .expect("decoded foreign policy");
        assert_eq!(
            restamp_carrier_capabilities::<Cpl0>(weakened_policy, &slot),
            Err(CapabilityConflict::InvalidInheritedRecord),
        );
        assert_eq!(raw.read(), None);
    }
}
