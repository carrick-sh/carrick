//! Carrier lifetime and process lifetime boot facts shared by both ISAs.

use core::num::{NonZeroU8, NonZeroU32};

use carrick_guest_arch::CounterFrequency;

/// How a carrier executes a born thread.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum ThreadExecutors {
    /// One executor is constructed for every born thread.
    Siblings = 1,
    /// Threads are ring tasks on a fixed pool of seats.
    RingScheduled = 2,
    /// Only the root can execute; thread clone must be refused.
    RootOnly = 3,
}

/// Nonzero guest-visible CPU count.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(transparent)]
pub struct CpuCount(NonZeroU8);

impl CpuCount {
    pub const fn new(count: NonZeroU8) -> Self {
        Self(count)
    }

    pub const fn get(self) -> NonZeroU8 {
        self.0
    }
}

/// Nonzero carrier seat budget.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(transparent)]
pub struct VcpuBudget(NonZeroU32);

impl VcpuBudget {
    pub const fn new(budget: NonZeroU32) -> Self {
        Self(budget)
    }

    pub const fn get(self) -> NonZeroU32 {
        self.0
    }
}

/// Immutable facts constructed by the carrier before any guest boot code.
/// There is deliberately no default or zero frequency.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(C)]
pub struct CarrierCapabilities {
    executors: ThreadExecutors,
    cpu_count: CpuCount,
    vcpu_budget: VcpuBudget,
    counter_frequency: CounterFrequency,
}

impl CarrierCapabilities {
    pub const fn new(
        executors: ThreadExecutors,
        cpu_count: CpuCount,
        vcpu_budget: VcpuBudget,
        counter_frequency: CounterFrequency,
    ) -> Self {
        Self {
            executors,
            cpu_count,
            vcpu_budget,
            counter_frequency,
        }
    }

    pub const fn executors(self) -> ThreadExecutors {
        self.executors
    }

    pub const fn cpu_count(self) -> CpuCount {
        self.cpu_count
    }

    pub const fn vcpu_budget(self) -> VcpuBudget {
        self.vcpu_budget
    }

    pub const fn counter_frequency(self) -> CounterFrequency {
        self.counter_frequency
    }
}

/// Identity issued for one process, never inherited by its fork child.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(C)]
pub struct RootIdentity {
    namespace_pid: NonZeroU32,
    tid: NonZeroU32,
}

impl RootIdentity {
    /// A process root is its thread-group leader in its own PID namespace.
    pub const fn new(leader: NonZeroU32) -> Self {
        Self {
            namespace_pid: leader,
            tid: leader,
        }
    }

    /// Validate the two namespace answers at process creation.
    pub fn of_namespace(pid: Option<u32>, tid: Option<u32>) -> Option<Self> {
        let leader = NonZeroU32::new(pid?)?;
        (tid? == leader.get()).then_some(Self::new(leader))
    }

    pub const fn pid(self) -> NonZeroU32 {
        self.namespace_pid
    }

    pub const fn namespace_pid(self) -> NonZeroU32 {
        self.namespace_pid
    }

    pub const fn tid(self) -> NonZeroU32 {
        self.tid
    }
}

/// Separate ABI layout rows for the carrier and process lifetime records.
pub const CARRIER_CAPABILITIES_LAYOUT_FACTS: [u64; 10] = [
    1,
    core::mem::size_of::<CarrierCapabilities>() as u64,
    core::mem::align_of::<CarrierCapabilities>() as u64,
    core::mem::offset_of!(CarrierCapabilities, executors) as u64,
    core::mem::offset_of!(CarrierCapabilities, cpu_count) as u64,
    core::mem::offset_of!(CarrierCapabilities, vcpu_budget) as u64,
    core::mem::offset_of!(CarrierCapabilities, counter_frequency) as u64,
    ThreadExecutors::Siblings as u64,
    ThreadExecutors::RingScheduled as u64,
    ThreadExecutors::RootOnly as u64,
];

pub const ROOT_IDENTITY_LAYOUT_FACTS: [u64; 5] = [
    1,
    core::mem::size_of::<RootIdentity>() as u64,
    core::mem::align_of::<RootIdentity>() as u64,
    core::mem::offset_of!(RootIdentity, namespace_pid) as u64,
    core::mem::offset_of!(RootIdentity, tid) as u64,
];
