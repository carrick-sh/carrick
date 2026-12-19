//! Carrier lifetime and process lifetime boot facts shared by both ISAs.

use core::num::{NonZeroU8, NonZeroU32};

use crate::CounterFrequency;

/// How a carrier executes a born thread (plan §3 row 1).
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

/// Whether the carrier serves process `fork`/`vfork`/`clone` (plan §3 row 2).
/// Fail-closed reading: [`ProcessFork::Refused`] (counted `ENOSYS`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum ProcessFork {
    /// Process fork is served natively by the carrier.
    Native = 1,
    /// Process fork is refused with counted `ENOSYS`.
    Refused = 2,
}

/// How the carrier serves `execve`/`execveat` (plan §3 row 3).
/// Fail-closed reading: [`ExecVenue::Refused`] (counted `ENOSYS`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum ExecVenue {
    /// Exec builds and enters a successor image natively.
    NativeSuccessor = 1,
    /// Exec is refused with counted `ENOSYS`.
    Refused = 2,
}

/// Whether the carrier delivers guest signal frames or only default actions
/// (plan §3 row 4). Fail-closed reading: [`SignalDelivery::DefaultActionOnly`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum SignalDelivery {
    /// Full guest signal delivery (custom handlers, `sigaltstack`, `rt_sigreturn`, etc.).
    Full = 1,
    /// Only `SIG_DFL`/`SIG_IGN` and default signal termination; delivery syscalls fail closed.
    DefaultActionOnly = 2,
}

/// Whether the carrier serves guest POSIX/itimer/timerfd timers (plan §3 row 5).
/// Fail-closed reading: [`TimerDelivery::Refused`] (counted `ENOSYS`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum TimerDelivery {
    /// Guest timer delivery is wired and served.
    Full = 1,
    /// Timer syscalls fail closed with counted `ENOSYS`.
    Refused = 2,
}

/// Whether the carrier serves job-control stop/continue transitions (plan §3 row 6).
/// Fail-closed reading: [`JobControl::Refused`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum JobControl {
    /// Job-control stop/continue is served.
    Served = 1,
    /// Job-control stop is refused rather than failing the run.
    Refused = 2,
}

/// Whether guest COW supply uses the carrier's owner grant pool or stays host-only
/// (plan §3 row 7). Fail-closed reading: [`CowSupply::HostOnly`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum CowSupply {
    /// Carrier supplies guest COW pages through its grant settlement pool.
    GuestGrant = 1,
    /// COW supply is served on the host only.
    HostOnly = 2,
}

/// Who serves an admitted root's private file pages on first touch (plan §3 row 8).
///
/// A delegated root's private file mapping is placed and leased into the
/// root, and from then on only the owner's frame grant can supply its pages:
/// the host retires its own backing. So a carrier answers `OwnerGrant` only
/// when it serves that grant; every other carrier keeps such mappings on the
/// host's eager venue, which the host can back and fault in itself.
/// Fail-closed reading: [`PrivateFileVenue::HostEager`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum PrivateFileVenue {
    /// The carrier's owner frame grant supplies each page from the source.
    OwnerGrant = 1,
    /// The host copies the file in at mmap and serves the pages itself.
    HostEager = 2,
}

/// Who serves the run root's `execve`/`execveat` (#4225, design v2 L6b).
///
/// A ring venue stages, settles and publishes the root's exec in the ring and
/// hands the settlement to the loaded lane, which retargets the seat after the
/// successor is published. A host-forward venue still forwards the root's exec
/// to the host (HVF, until L7b retires it). The two have no common fallback:
/// a ring venue has no host exec to forward to, and a host-forward venue has
/// no ring settlement to retarget from, so the stamp must name its venue
/// exactly. Fail-closed reading: [`RootExec::HostForward`], the venue every
/// carrier stamped before this row existed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum RootExec {
    /// The ring serves the root's exec; the loaded lane retargets its seat.
    Ring = 1,
    /// The root's exec forwards to the host.
    HostForward = 2,
}

/// Nonzero guest-visible CPU count (plan §3 row 14).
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

/// Nonzero carrier seat budget (plan §3 row 15).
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

/// Exhaustive initialization record for [`CarrierCapabilities`].
/// Deliberately has no `Default`: every carrier must name every capability.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CarrierCapabilitiesInit {
    pub executors: ThreadExecutors,
    pub cpu_count: CpuCount,
    pub vcpu_budget: VcpuBudget,
    pub counter_frequency: CounterFrequency,
    pub process_fork: ProcessFork,
    pub exec_venue: ExecVenue,
    pub signal_delivery: SignalDelivery,
    pub timer_delivery: TimerDelivery,
    pub job_control: JobControl,
    pub cow_supply: CowSupply,
    pub private_file_venue: PrivateFileVenue,
    pub root_exec: RootExec,
}

/// Immutable facts constructed by the carrier before any guest boot code.
/// There is deliberately no default or zero frequency.
///
/// A caller cannot assemble a stamped record directly:
/// ```compile_fail,E0451
/// use carrick_guest_arch::carrier_capabilities::{CarrierCapabilities, ThreadExecutors};
/// let _ = CarrierCapabilities { executors: ThreadExecutors::RootOnly, ..panic!() };
/// ```
/// The old safe constructor must stay absent:
/// ```compile_fail,E0599
/// use carrick_guest_arch::carrier_capabilities::CarrierCapabilities;
/// let _ = CarrierCapabilities::new(panic!());
/// ```
/// The lower mint requires an explicit unsafe boundary:
/// ```compile_fail,E0133
/// use carrick_guest_arch::carrier_capabilities::CarrierCapabilities;
/// let _ = CarrierCapabilities::from_parts_unchecked(panic!());
/// ```
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(C)]
pub struct CarrierCapabilities {
    executors: ThreadExecutors,
    cpu_count: CpuCount,
    vcpu_budget: VcpuBudget,
    counter_frequency: CounterFrequency,
    process_fork: ProcessFork,
    exec_venue: ExecVenue,
    signal_delivery: SignalDelivery,
    timer_delivery: TimerDelivery,
    job_control: JobControl,
    cow_supply: CowSupply,
    private_file_venue: PrivateFileVenue,
    root_exec: RootExec,
}

impl CarrierCapabilities {
    /// # Safety
    /// Only the carrier topology mint or the checked slot codec may assemble
    /// this guest-visible record. All fields must agree with the host's
    /// measured topology and the carrier's implemented policies.
    pub const unsafe fn from_parts_unchecked(init: CarrierCapabilitiesInit) -> Self {
        Self {
            executors: init.executors,
            cpu_count: init.cpu_count,
            vcpu_budget: init.vcpu_budget,
            counter_frequency: init.counter_frequency,
            process_fork: init.process_fork,
            exec_venue: init.exec_venue,
            signal_delivery: init.signal_delivery,
            timer_delivery: init.timer_delivery,
            job_control: init.job_control,
            cow_supply: init.cow_supply,
            private_file_venue: init.private_file_venue,
            root_exec: init.root_exec,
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

    pub const fn process_fork(self) -> ProcessFork {
        self.process_fork
    }

    pub const fn exec_venue(self) -> ExecVenue {
        self.exec_venue
    }

    pub const fn signal_delivery(self) -> SignalDelivery {
        self.signal_delivery
    }

    pub const fn timer_delivery(self) -> TimerDelivery {
        self.timer_delivery
    }

    pub const fn job_control(self) -> JobControl {
        self.job_control
    }

    pub const fn cow_supply(self) -> CowSupply {
        self.cow_supply
    }

    pub const fn private_file_venue(self) -> PrivateFileVenue {
        self.private_file_venue
    }

    pub const fn root_exec(self) -> RootExec {
        self.root_exec
    }

    /// Encode the policy rows into the 64-bit wire word (4 bits per row).
    /// Nibbles 7..=12 are retired (rows 9, 17, 18, 19, 20, 21) and stay zero;
    /// nibble 13 is the root exec row.
    pub const fn encode_policies(self) -> u64 {
        (self.process_fork as u64)
            | ((self.exec_venue as u64) << 4)
            | ((self.signal_delivery as u64) << 8)
            | ((self.timer_delivery as u64) << 12)
            | ((self.job_control as u64) << 16)
            | ((self.cow_supply as u64) << 20)
            | ((self.private_file_venue as u64) << 24)
            | ((self.root_exec as u64) << ROOT_EXEC_SHIFT)
    }

    /// Decode the wire words with fail-closed semantics:
    /// - Required fields (`executors`, `cpu_count`, `vcpu_budget`, `counter_frequency`,
    ///   return `None` when absent or invalid.
    /// - Any bit outside the live policy nibbles (the retired rows 9, 17, 18,
    ///   19, 20 and 21, and everything above nibble 13) returns `None`: a stamp this
    ///   reader cannot interpret never boots.
    /// - Non-required policy rows decode any unstamped (`0`) or unknown nibble to
    ///   their refusing variant.
    pub const fn decode_from_wire(facts: u64, frequency: u64, policies: u64) -> Option<Self> {
        if policies & !LIVE_POLICY_NIBBLES != 0 {
            return None;
        }
        let executors = match facts & 0xff {
            1 => ThreadExecutors::Siblings,
            2 => ThreadExecutors::RingScheduled,
            3 => ThreadExecutors::RootOnly,
            _ => return None,
        };
        let Some(cpus) = NonZeroU8::new((facts >> 8) as u8) else {
            return None;
        };
        let Some(seats) = NonZeroU32::new((facts >> 16) as u32) else {
            return None;
        };
        let Some(freq) = core::num::NonZeroU64::new(frequency) else {
            return None;
        };
        let process_fork = match policies & 0xf {
            1 => ProcessFork::Native,
            _ => ProcessFork::Refused,
        };
        let exec_venue = match (policies >> 4) & 0xf {
            1 => ExecVenue::NativeSuccessor,
            _ => ExecVenue::Refused,
        };
        let signal_delivery = match (policies >> 8) & 0xf {
            1 => SignalDelivery::Full,
            _ => SignalDelivery::DefaultActionOnly,
        };
        let timer_delivery = match (policies >> 12) & 0xf {
            1 => TimerDelivery::Full,
            _ => TimerDelivery::Refused,
        };
        let job_control = match (policies >> 16) & 0xf {
            1 => JobControl::Served,
            _ => JobControl::Refused,
        };
        let cow_supply = match (policies >> 20) & 0xf {
            1 => CowSupply::GuestGrant,
            _ => CowSupply::HostOnly,
        };
        let private_file_venue = match (policies >> 24) & 0xf {
            1 => PrivateFileVenue::OwnerGrant,
            _ => PrivateFileVenue::HostEager,
        };
        let root_exec = match (policies >> ROOT_EXEC_SHIFT) & 0xf {
            1 => RootExec::Ring,
            _ => RootExec::HostForward,
        };
        Some(Self {
            executors,
            cpu_count: CpuCount::new(cpus),
            vcpu_budget: VcpuBudget::new(seats),
            counter_frequency: CounterFrequency::new(freq),
            process_fork,
            exec_venue,
            signal_delivery,
            timer_delivery,
            job_control,
            cow_supply,
            private_file_venue,
            root_exec,
        })
    }

    /// Admit this stamp against what the carrier actually implements.
    ///
    /// A row may refuse more than its venue implements (fail closed), never
    /// advertise more: advertising a served policy the venue refuses is a
    /// conflict. COW supply (row 7) has no honourable refusing side on a
    /// grant venue, so it must match exactly. Every backend calls this
    /// before any guest instruction runs.
    pub const fn admit(self, implemented: ImplementedPolicies) -> Result<(), PolicyConflict> {
        if matches!(self.process_fork, ProcessFork::Native)
            && matches!(implemented.process_fork, ProcessFork::Refused)
        {
            return Err(PolicyConflict::ProcessFork);
        }
        if matches!(self.exec_venue, ExecVenue::NativeSuccessor)
            && matches!(implemented.exec_venue, ExecVenue::Refused)
        {
            return Err(PolicyConflict::ExecVenue);
        }
        if matches!(self.signal_delivery, SignalDelivery::Full)
            && matches!(
                implemented.signal_delivery,
                SignalDelivery::DefaultActionOnly
            )
        {
            return Err(PolicyConflict::SignalDelivery);
        }
        if matches!(self.timer_delivery, TimerDelivery::Full)
            && matches!(implemented.timer_delivery, TimerDelivery::Refused)
        {
            return Err(PolicyConflict::TimerDelivery);
        }
        if matches!(self.job_control, JobControl::Served)
            && matches!(implemented.job_control, JobControl::Refused)
        {
            return Err(PolicyConflict::JobControl);
        }
        // Row 7 must match exactly. A `GuestGrant` venue's guest-owned
        // descriptor lane leaves in-ring copies into armed COW pages to the
        // carrier's grant supply, with no host fallback, so it cannot honour
        // a `HostOnly` stamp by refusing grants; and a `HostOnly` venue has
        // no grant supply to advertise.
        if self.cow_supply as u8 != implemented.cow_supply as u8 {
            return Err(PolicyConflict::CowSupply);
        }
        if matches!(self.private_file_venue, PrivateFileVenue::OwnerGrant)
            && matches!(implemented.private_file_venue, PrivateFileVenue::HostEager)
        {
            return Err(PolicyConflict::PrivateFileVenue);
        }
        // The root exec row must match exactly: neither venue can serve the
        // other's root exec (see [`RootExec`]).
        if self.root_exec as u8 != implemented.root_exec as u8 {
            return Err(PolicyConflict::RootExec);
        }
        Ok(())
    }
}

/// The root exec row's nibble (13), past the retired rows 7..=12.
const ROOT_EXEC_SHIFT: u32 = 52;

/// Every bit of the policy word a live row owns: nibbles 0..=6 and 13.
pub const LIVE_POLICY_NIBBLES: u64 = 0x00f0_0000_0fff_ffff;

/// What one carrier's backend and execution venue really implement, declared
/// beside the code that implements it (never derived from its stamp), and
/// checked against the stamp by [`CarrierCapabilities::admit`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ImplementedPolicies {
    pub process_fork: ProcessFork,
    pub exec_venue: ExecVenue,
    pub signal_delivery: SignalDelivery,
    pub timer_delivery: TimerDelivery,
    pub job_control: JobControl,
    pub cow_supply: CowSupply,
    pub private_file_venue: PrivateFileVenue,
    pub root_exec: RootExec,
}

/// The row of a stamp that advertises more than its carrier implements.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PolicyConflict {
    ProcessFork,
    ExecVenue,
    SignalDelivery,
    TimerDelivery,
    JobControl,
    CowSupply,
    PrivateFileVenue,
    RootExec,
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
pub const CARRIER_CAPABILITIES_LAYOUT_FACTS: [u64; 34] = [
    3,
    24,
    8,
    0,
    1,
    4,
    8,
    16,
    17,
    18,
    19,
    20,
    21,
    22,
    23,
    ThreadExecutors::Siblings as u64,
    ThreadExecutors::RingScheduled as u64,
    ThreadExecutors::RootOnly as u64,
    ProcessFork::Native as u64,
    ProcessFork::Refused as u64,
    ExecVenue::NativeSuccessor as u64,
    ExecVenue::Refused as u64,
    SignalDelivery::Full as u64,
    SignalDelivery::DefaultActionOnly as u64,
    TimerDelivery::Full as u64,
    TimerDelivery::Refused as u64,
    JobControl::Served as u64,
    JobControl::Refused as u64,
    CowSupply::GuestGrant as u64,
    CowSupply::HostOnly as u64,
    PrivateFileVenue::OwnerGrant as u64,
    PrivateFileVenue::HostEager as u64,
    RootExec::Ring as u64,
    RootExec::HostForward as u64,
];

pub const ROOT_IDENTITY_LAYOUT_FACTS: [u64; 5] = [
    1,
    core::mem::size_of::<RootIdentity>() as u64,
    core::mem::align_of::<RootIdentity>() as u64,
    core::mem::offset_of!(RootIdentity, namespace_pid) as u64,
    core::mem::offset_of!(RootIdentity, tid) as u64,
];

// Literal wire layout pinned for both image ABIs (ARM EL1 and x86 CPL0).
const _: () = {
    assert!(core::mem::size_of::<CarrierCapabilities>() == 24);
    assert!(core::mem::align_of::<CarrierCapabilities>() == 8);
    assert!(core::mem::offset_of!(CarrierCapabilities, executors) == 0);
    assert!(core::mem::offset_of!(CarrierCapabilities, cpu_count) == 1);
    assert!(core::mem::offset_of!(CarrierCapabilities, vcpu_budget) == 4);
    assert!(core::mem::offset_of!(CarrierCapabilities, counter_frequency) == 8);
    assert!(core::mem::offset_of!(CarrierCapabilities, process_fork) == 16);
    assert!(core::mem::offset_of!(CarrierCapabilities, exec_venue) == 17);
    assert!(core::mem::offset_of!(CarrierCapabilities, signal_delivery) == 18);
    assert!(core::mem::offset_of!(CarrierCapabilities, timer_delivery) == 19);
    assert!(core::mem::offset_of!(CarrierCapabilities, job_control) == 20);
    assert!(core::mem::offset_of!(CarrierCapabilities, cow_supply) == 21);
    assert!(core::mem::offset_of!(CarrierCapabilities, private_file_venue) == 22);
    assert!(core::mem::offset_of!(CarrierCapabilities, root_exec) == 23);
    assert!(ThreadExecutors::Siblings as u64 == 1);
    assert!(ThreadExecutors::RingScheduled as u64 == 2);
    assert!(ThreadExecutors::RootOnly as u64 == 3);
    assert!(ProcessFork::Native as u64 == 1);
    assert!(ProcessFork::Refused as u64 == 2);
    assert!(ExecVenue::NativeSuccessor as u64 == 1);
    assert!(ExecVenue::Refused as u64 == 2);
    assert!(SignalDelivery::Full as u64 == 1);
    assert!(SignalDelivery::DefaultActionOnly as u64 == 2);
    assert!(TimerDelivery::Full as u64 == 1);
    assert!(TimerDelivery::Refused as u64 == 2);
    assert!(JobControl::Served as u64 == 1);
    assert!(JobControl::Refused as u64 == 2);
    assert!(CowSupply::GuestGrant as u64 == 1);
    assert!(CowSupply::HostOnly as u64 == 2);
    assert!(PrivateFileVenue::OwnerGrant as u64 == 1);
    assert!(PrivateFileVenue::HostEager as u64 == 2);
    assert!(RootExec::Ring as u64 == 1);
    assert!(RootExec::HostForward as u64 == 2);

    assert!(core::mem::size_of::<RootIdentity>() == 8);
    assert!(core::mem::align_of::<RootIdentity>() == 4);
    assert!(core::mem::offset_of!(RootIdentity, namespace_pid) == 0);
    assert!(core::mem::offset_of!(RootIdentity, tid) == 4);
};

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
    fn carrier_capabilities() {
        assert_eq!(
            (
                size_of::<CarrierCapabilities>(),
                align_of::<CarrierCapabilities>()
            ),
            (24, 8)
        );
        // Exhaustive pattern makes newly added fields require a manifest entry.
        let _ = |CarrierCapabilities {
                     executors: _,
                     cpu_count: _,
                     vcpu_budget: _,
                     counter_frequency: _,
                     process_fork: _,
                     exec_venue: _,
                     signal_delivery: _,
                     timer_delivery: _,
                     job_control: _,
                     cow_supply: _,
                     private_file_venue: _,
                     root_exec: _,
                 }: CarrierCapabilities| {};
        field!(CarrierCapabilities, executors, ThreadExecutors, 0, 1, 1);
        field!(CarrierCapabilities, cpu_count, CpuCount, 1, 1, 1);
        field!(CarrierCapabilities, vcpu_budget, VcpuBudget, 4, 4, 4);
        field!(
            CarrierCapabilities,
            counter_frequency,
            CounterFrequency,
            8,
            8,
            8
        );
        field!(CarrierCapabilities, process_fork, ProcessFork, 16, 1, 1);
        field!(CarrierCapabilities, exec_venue, ExecVenue, 17, 1, 1);
        field!(
            CarrierCapabilities,
            signal_delivery,
            SignalDelivery,
            18,
            1,
            1
        );
        field!(CarrierCapabilities, timer_delivery, TimerDelivery, 19, 1, 1);
        field!(CarrierCapabilities, job_control, JobControl, 20, 1, 1);
        field!(CarrierCapabilities, cow_supply, CowSupply, 21, 1, 1);
        field!(
            CarrierCapabilities,
            private_file_venue,
            PrivateFileVenue,
            22,
            1,
            1
        );
        field!(CarrierCapabilities, root_exec, RootExec, 23, 1, 1);
        assert_eq!(
            CARRIER_CAPABILITIES_LAYOUT_FACTS,
            [
                3, 24, 8, 0, 1, 4, 8, 16, 17, 18, 19, 20, 21, 22, 23, 1, 2, 3, 1, 2, 1, 2, 1, 2, 1,
                2, 1, 2, 1, 2, 1, 2, 1, 2
            ]
        );
    }

    #[test]
    fn root_identity() {
        assert_eq!(
            (size_of::<RootIdentity>(), align_of::<RootIdentity>()),
            (8, 4)
        );
        // Exhaustive pattern makes newly added fields require a manifest entry.
        let _ = |RootIdentity {
                     namespace_pid: _,
                     tid: _,
                 }: RootIdentity| {};
        field!(RootIdentity, namespace_pid, NonZeroU32, 0, 4, 4);
        field!(RootIdentity, tid, NonZeroU32, 4, 4, 4);
        assert_eq!(ROOT_IDENTITY_LAYOUT_FACTS, [1, 8, 4, 0, 4]);
    }

    #[test]
    fn wire_decode_fails_closed_on_unknown_and_rejects_missing_required() {
        let valid_facts = (2u64 << 16) | (2u64 << 8) | (ThreadExecutors::RingScheduled as u64);
        let valid_freq = 1_000_000_000u64;
        // Missing required facts -> None.
        assert_eq!(
            CarrierCapabilities::decode_from_wire(0, valid_freq, 0),
            None
        );
        assert_eq!(
            CarrierCapabilities::decode_from_wire(valid_facts, 0, 0),
            None
        );
        assert!(CarrierCapabilities::decode_from_wire(valid_facts, valid_freq, 0).is_some());
        // A stamp in any retired nibble (rows 9, 17, 18, 19, 20, 21) or above
        // the live word is uninterpretable: it never boots.
        for shift in [28u32, 32, 33, 36, 39, 40, 44, 48, 56, 60, 63] {
            assert_eq!(
                CarrierCapabilities::decode_from_wire(valid_facts, valid_freq, 1 << shift),
                None,
                "retired nibble at bit {shift}"
            );
        }
        // Required field valid, all non-required nibbles zero (unstamped) or 0xf (unknown):
        // every non-required field MUST decode to its refusing/fail-closed variant.
        for noise in [0u64, 0xfu64] {
            let mut word = 0u64;
            for shift in [0, 4, 8, 12, 16, 20, 24, 52] {
                word |= noise << shift;
            }
            let decoded = CarrierCapabilities::decode_from_wire(valid_facts, valid_freq, word)
                .expect("required fields valid");
            assert_eq!(decoded.process_fork(), ProcessFork::Refused);
            assert_eq!(decoded.exec_venue(), ExecVenue::Refused);
            assert_eq!(decoded.signal_delivery(), SignalDelivery::DefaultActionOnly);
            assert_eq!(decoded.timer_delivery(), TimerDelivery::Refused);
            assert_eq!(decoded.job_control(), JobControl::Refused);
            assert_eq!(decoded.cow_supply(), CowSupply::HostOnly);
            assert_eq!(decoded.private_file_venue(), PrivateFileVenue::HostEager);
            assert_eq!(decoded.root_exec(), RootExec::HostForward);
        }
    }

    fn serving() -> CarrierCapabilities {
        unsafe {
            CarrierCapabilities::from_parts_unchecked(CarrierCapabilitiesInit {
                executors: ThreadExecutors::Siblings,
                cpu_count: CpuCount::new(NonZeroU8::MIN),
                vcpu_budget: VcpuBudget::new(NonZeroU32::MIN),
                counter_frequency: CounterFrequency::new(core::num::NonZeroU64::MIN),
                process_fork: ProcessFork::Native,
                exec_venue: ExecVenue::NativeSuccessor,
                signal_delivery: SignalDelivery::Full,
                timer_delivery: TimerDelivery::Full,
                job_control: JobControl::Served,
                cow_supply: CowSupply::GuestGrant,
                private_file_venue: PrivateFileVenue::OwnerGrant,
                root_exec: RootExec::Ring,
            })
        }
    }

    const REFUSING: ImplementedPolicies = ImplementedPolicies {
        process_fork: ProcessFork::Refused,
        exec_venue: ExecVenue::Refused,
        signal_delivery: SignalDelivery::DefaultActionOnly,
        timer_delivery: TimerDelivery::Refused,
        job_control: JobControl::Refused,
        cow_supply: CowSupply::HostOnly,
        private_file_venue: PrivateFileVenue::HostEager,
        root_exec: RootExec::HostForward,
    };

    #[test]
    fn admission_refuses_each_row_advertised_beyond_its_implementation() {
        let all = ImplementedPolicies {
            process_fork: ProcessFork::Native,
            exec_venue: ExecVenue::NativeSuccessor,
            signal_delivery: SignalDelivery::Full,
            timer_delivery: TimerDelivery::Full,
            job_control: JobControl::Served,
            cow_supply: CowSupply::GuestGrant,
            private_file_venue: PrivateFileVenue::OwnerGrant,
            root_exec: RootExec::Ring,
        };
        assert_eq!(serving().admit(all), Ok(()));
        // Each row alone, refused by the implementation, is named.
        let cases: [(ImplementedPolicies, PolicyConflict); 8] = [
            (
                ImplementedPolicies {
                    process_fork: REFUSING.process_fork,
                    ..all
                },
                PolicyConflict::ProcessFork,
            ),
            (
                ImplementedPolicies {
                    exec_venue: REFUSING.exec_venue,
                    ..all
                },
                PolicyConflict::ExecVenue,
            ),
            (
                ImplementedPolicies {
                    signal_delivery: REFUSING.signal_delivery,
                    ..all
                },
                PolicyConflict::SignalDelivery,
            ),
            (
                ImplementedPolicies {
                    timer_delivery: REFUSING.timer_delivery,
                    ..all
                },
                PolicyConflict::TimerDelivery,
            ),
            (
                ImplementedPolicies {
                    job_control: REFUSING.job_control,
                    ..all
                },
                PolicyConflict::JobControl,
            ),
            (
                ImplementedPolicies {
                    cow_supply: REFUSING.cow_supply,
                    ..all
                },
                PolicyConflict::CowSupply,
            ),
            (
                ImplementedPolicies {
                    private_file_venue: REFUSING.private_file_venue,
                    ..all
                },
                PolicyConflict::PrivateFileVenue,
            ),
            (
                ImplementedPolicies {
                    root_exec: REFUSING.root_exec,
                    ..all
                },
                PolicyConflict::RootExec,
            ),
        ];
        for (implemented, row) in cases {
            assert_eq!(serving().admit(implemented), Err(row));
        }
        // Refusing more than implemented is always admissible.
        let refusing = CarrierCapabilities::decode_from_wire((1 << 16) | (1 << 8) | 3, 1, 0)
            .expect("decodable");
        assert_eq!(refusing.admit(REFUSING), Ok(()));
        assert_eq!(
            refusing.admit(ImplementedPolicies {
                cow_supply: CowSupply::HostOnly,
                root_exec: RootExec::HostForward,
                ..all
            }),
            Ok(())
        );
    }

    /// The root exec row admits only an exact match, and an unstamped or
    /// unknown nibble reads as the host-forward venue every carrier stamped
    /// before the row existed.
    #[test]
    fn root_exec_admits_only_its_exact_venue() {
        let facts = (1 << 16) | (1 << 8) | 3;
        let ring_venue = ImplementedPolicies {
            root_exec: RootExec::Ring,
            ..REFUSING
        };
        let ring = CarrierCapabilities::decode_from_wire(
            facts,
            1,
            (RootExec::Ring as u64) << ROOT_EXEC_SHIFT,
        )
        .expect("decodable");
        let forward = CarrierCapabilities::decode_from_wire(facts, 1, 0).expect("decodable");
        assert_eq!(ring.root_exec(), RootExec::Ring);
        assert_eq!(forward.root_exec(), RootExec::HostForward);
        assert_eq!(
            CarrierCapabilities::decode_from_wire(facts, 1, ring.encode_policies()),
            Some(ring)
        );
        assert_eq!(ring.admit(ring_venue), Ok(()));
        assert_eq!(forward.admit(REFUSING), Ok(()));
        assert_eq!(ring.admit(REFUSING), Err(PolicyConflict::RootExec));
        assert_eq!(forward.admit(ring_venue), Err(PolicyConflict::RootExec));
    }

    /// Row 7 admits only an exact match: a grant venue (HVF) refuses a
    /// `HostOnly` stamp, which its live supply could not honour, and a
    /// host-only venue refuses `GuestGrant`.
    #[test]
    fn cow_supply_admits_only_its_exact_venue() {
        let grant_venue = ImplementedPolicies {
            cow_supply: CowSupply::GuestGrant,
            ..REFUSING
        };
        let host_only = CarrierCapabilities::decode_from_wire(
            (1 << 16) | (1 << 8) | 3,
            1,
            (CowSupply::HostOnly as u64) << 20,
        )
        .expect("decodable");
        let guest_grant = CarrierCapabilities::decode_from_wire(
            (1 << 16) | (1 << 8) | 3,
            1,
            (CowSupply::GuestGrant as u64) << 20,
        )
        .expect("decodable");
        assert_eq!(host_only.admit(grant_venue), Err(PolicyConflict::CowSupply));
        assert_eq!(guest_grant.admit(grant_venue), Ok(()));
        assert_eq!(host_only.admit(REFUSING), Ok(()));
        assert_eq!(guest_grant.admit(REFUSING), Err(PolicyConflict::CowSupply));
    }
}
