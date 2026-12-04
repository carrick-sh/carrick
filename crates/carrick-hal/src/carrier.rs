//! One measured topology and one capability stamp for every carrier backend.
use core::num::{NonZeroU8, NonZeroU32};

use carrick_guest_arch::CounterFrequency;
use carrick_guest_arch::carrier_capabilities::{
    CarrierCapabilities, CarrierCapabilitiesInit, CpuCount, ImplementedPolicies, PolicyConflict,
    ThreadExecutors, VcpuBudget,
};
pub use carrick_sched_core::CarrierCapabilitiesSlot;

/// Rows a carrier's production paths implement. The policy fields are the
/// existing K2 implementation declaration, kept beside the backend code.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CarrierProfile {
    pub executors: ThreadExecutors,
    pub policies: ImplementedPolicies,
}

mod sealed {
    pub trait Sealed {}
}

/// The per-CPU storage compiled into one guest image, never a runtime choice.
pub trait CarrierImage: sealed::Sealed {
    const CPU_CAPACITY: NonZeroU8;
    const EXACT_POLICIES: bool;
}

pub struct El1Image;
impl sealed::Sealed for El1Image {}
impl CarrierImage for El1Image {
    const CPU_CAPACITY: NonZeroU8 = NonZeroU8::new(super::MAX_GUEST_CPUS as u8).unwrap();
    const EXACT_POLICIES: bool = false;
}

pub struct Cpl0Image;
impl sealed::Sealed for Cpl0Image {}
impl CarrierImage for Cpl0Image {
    const CPU_CAPACITY: NonZeroU8 =
        NonZeroU8::new(carrick_core_abi::CPL0_IMAGE_CPU_CAPACITY as u8).unwrap();
    const EXACT_POLICIES: bool = true;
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

/// Immutable guest CPU count and executor budget for one carrier.
/// ```compile_fail,E0451
/// use carrick_hal::carrier::CarrierTopology;
/// let _ = CarrierTopology { ..panic!() };
/// ```
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CarrierTopology {
    cpu_count: CpuCount,
    vcpu_budget: VcpuBudget,
}
impl CarrierTopology {
    pub const fn cpu_count(self) -> CpuCount {
        self.cpu_count
    }
    pub const fn vcpu_budget(self) -> VcpuBudget {
        self.vcpu_budget
    }

    fn capabilities<B: CarrierBackend>(self, frequency: CounterFrequency) -> CarrierCapabilities {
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
            })
        }
    }
}

/// Derive the guest's one topology answer from host facts and image capacity.
pub fn carrier_topology<B: CarrierBackend>(backend: &B) -> CarrierTopology {
    let limits = HostCarrierLimits::new::<B::Image>(backend.per_vm_vcpu_max());
    let count = if B::PROFILE.executors == ThreadExecutors::RootOnly {
        1
    } else {
        carrick_host::host_facts::logical_cpu_count()
            .min(super::MAX_GUEST_CPUS)
            .min(usize::from(limits.image_cpu_capacity.get()))
    };
    let count = NonZeroU8::new(count as u8).unwrap_or(NonZeroU8::MIN);
    let budget = NonZeroU32::new(u32::from(count.get()).min(limits.per_vm_vcpu_max.get()))
        .unwrap_or(NonZeroU32::MIN);
    CarrierTopology {
        cpu_count: CpuCount::new(count),
        vcpu_budget: VcpuBudget::new(budget),
    }
}

/// A failed once-only stamp or a policy wider than the backend implements.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CapabilityConflict {
    Policy(PolicyConflict),
    AlreadyStamped,
}

/// Mint, admit, and stamp on the actual retained zone before guest entry.
/// A backend cannot submit a hand-built record to this entry:
/// ```compile_fail,E0308
/// use carrick_hal::carrier::{stamp_carrier_capabilities, CarrierBackend, CarrierTopology};
/// use carrick_guest_arch::{CounterFrequency, carrier_capabilities::CarrierCapabilities};
/// fn forge<B: CarrierBackend>(topology: &CarrierTopology, record: &CarrierCapabilities, counter: CounterFrequency) {
///     let _ = stamp_carrier_capabilities::<B>(topology, record, counter);
/// }
/// ```
pub fn stamp_carrier_capabilities<B: CarrierBackend>(
    topology: &CarrierTopology,
    slot: &CarrierCapabilitiesSlot,
    counter: CounterFrequency,
) -> Result<(), CapabilityConflict> {
    let record = topology.capabilities::<B>(counter);
    record
        .admit(B::PROFILE.policies)
        .map_err(CapabilityConflict::Policy)?;
    match slot.read() {
        // SAFETY: the HAL mint owns the stopped or local staging slot.
        None if unsafe { slot.publish_carrier_capabilities_unchecked(record) } => Ok(()),
        Some(existing) if !<B::Image as CarrierImage>::EXACT_POLICIES && existing == record => {
            Ok(())
        }
        _ => Err(CapabilityConflict::AlreadyStamped),
    }
}
