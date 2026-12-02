//! Capability-driven syscall refusal classifier shared across carriers and ISAs.
//!
//! Every refusal derived from [`CarrierCapabilities`] returns a typed
//! [`CapabilityRefusal`] with a counted guest errno (`ENOSYS`), replacing
//! carrier-local hardcoded syscall tables and run-ending errors.

use carrick_core_abi::carrier_capabilities::{
    CarrierCapabilities, ExecVenue, JobControl, ProcessFork, SignalDelivery, TimerDelivery,
};
use carrick_syscall_abi::{
    CanonicalNr, LINUX_CLONE_THREAD, LINUX_ENOSYS, LINUX_SIG_DFL, LINUX_SIG_IGN, LINUX_SIGSTOP,
    LINUX_SIGTSTP, LINUX_SIGTTIN, LINUX_SIGTTOU, LinuxErrno, nr,
};

/// Which carrier capability row refused a guest syscall.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CapabilityRefusal {
    /// `ProcessFork::Refused`: process creation (`clone` / `clone3` without `CLONE_THREAD`).
    ProcessFork,
    /// `ExecVenue::Refused`: image replacement (`execve` / `execveat`).
    ExecVenue,
    /// `SignalDelivery::DefaultActionOnly`: signal delivery or custom `rt_sigaction` handler.
    SignalDelivery,
    /// `TimerDelivery::Refused`: POSIX timers, interval timers, or `timerfd`.
    TimerDelivery,
    /// `JobControl::Refused`: stop-signal delivery when job control is not served.
    JobControl,
}

impl CapabilityRefusal {
    /// Guest errno returned for every capability refusal.
    #[must_use]
    pub const fn errno(self) -> LinuxErrno {
        LINUX_ENOSYS
    }
}

const TIMER_DELIVERY_SYSCALLS: [CanonicalNr; 14] = [
    nr::TIMERFD_CREATE,
    nr::TIMERFD_SETTIME,
    nr::TIMERFD_GETTIME,
    nr::GETITIMER,
    nr::SETITIMER,
    nr::TIMER_CREATE,
    nr::TIMER_GETTIME,
    nr::TIMER_GETOVERRUN,
    nr::TIMER_SETTIME,
    nr::TIMER_DELETE,
    nr::TIMER_GETTIME64,
    nr::TIMER_SETTIME64,
    nr::TIMERFD_GETTIME64,
    nr::TIMERFD_SETTIME64,
];

const SIGNAL_DELIVERY_SYSCALLS: [CanonicalNr; 12] = [
    nr::SIGNALFD4,
    nr::KILL,
    nr::TKILL,
    nr::TGKILL,
    nr::SIGALTSTACK,
    nr::RT_SIGSUSPEND,
    nr::RT_SIGPENDING,
    nr::RT_SIGTIMEDWAIT,
    nr::RT_SIGQUEUEINFO,
    nr::RT_SIGRETURN,
    nr::RT_TGSIGQUEUEINFO,
    nr::PIDFD_SEND_SIGNAL,
];

const fn is_stop_signal(signum: i32) -> bool {
    matches!(
        signum,
        LINUX_SIGSTOP | LINUX_SIGTSTP | LINUX_SIGTTIN | LINUX_SIGTTOU
    )
}

fn target_signal_for_call(number: CanonicalNr, args: &[u64; 6]) -> Option<i32> {
    if number == nr::KILL
        || number == nr::TKILL
        || number == nr::RT_SIGQUEUEINFO
        || number == nr::PIDFD_SEND_SIGNAL
    {
        Some(args[1] as i32)
    } else if number == nr::TGKILL || number == nr::RT_TGSIGQUEUEINFO {
        Some(args[2] as i32)
    } else {
        None
    }
}

/// Classify whether `number` with `args` must fail closed under `capabilities`.
///
/// `read_guest_u64` reads an 8-byte little-endian word from guest memory (used
/// to inspect `rt_sigaction`'s `sa_handler` or `clone3`'s `flags` field). If
/// `read_guest_u64` returns `None` for `rt_sigaction`, this returns `None` so
/// normal dispatch surfaces `-EFAULT`.
pub fn classify_capability_refusal(
    capabilities: &CarrierCapabilities,
    number: CanonicalNr,
    args: &[u64; 6],
    mut read_guest_u64: impl FnMut(u64) -> Option<u64>,
) -> Option<CapabilityRefusal> {
    // Row 2: Process fork.
    if capabilities.process_fork() == ProcessFork::Refused {
        if number == nr::CLONE && (args[0] & LINUX_CLONE_THREAD) == 0 {
            return Some(CapabilityRefusal::ProcessFork);
        }
        if number == nr::CLONE3 {
            let flags = if args[0] != 0 {
                read_guest_u64(args[0])
            } else {
                None
            };
            if flags.is_none_or(|f| (f & LINUX_CLONE_THREAD) == 0) {
                return Some(CapabilityRefusal::ProcessFork);
            }
        }
    }

    // Row 3: Exec venue.
    if capabilities.exec_venue() == ExecVenue::Refused
        && (number == nr::EXECVE || number == nr::EXECVEAT)
    {
        return Some(CapabilityRefusal::ExecVenue);
    }

    // Row 5: Timer delivery.
    if capabilities.timer_delivery() == TimerDelivery::Refused
        && TIMER_DELIVERY_SYSCALLS.contains(&number)
    {
        return Some(CapabilityRefusal::TimerDelivery);
    }

    // Row 4: Signal delivery.
    if capabilities.signal_delivery() == SignalDelivery::DefaultActionOnly {
        if number == nr::RT_SIGACTION {
            // `SIG_DFL` (0), `SIG_IGN` (1), and read-only queries (`new_action == 0`)
            // live purely in `SignalTable`, whereas installing a custom user handler
            // requires guest signal frame delivery and fails closed with `-ENOSYS`.
            let new_action = args[1];
            if new_action == 0 {
                return None;
            }
            let sa_handler = read_guest_u64(new_action)?;
            if sa_handler != LINUX_SIG_DFL && sa_handler != LINUX_SIG_IGN {
                return Some(CapabilityRefusal::SignalDelivery);
            }
            return None;
        }
        if SIGNAL_DELIVERY_SYSCALLS.contains(&number) {
            return Some(CapabilityRefusal::SignalDelivery);
        }
    }

    // Row 6: Job control (even when signal delivery is full, stop signals are refused).
    if capabilities.job_control() == JobControl::Refused
        && target_signal_for_call(number, args).is_some_and(is_stop_signal)
    {
        return Some(CapabilityRefusal::JobControl);
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use carrick_core_abi::carrier_capabilities::{
        CarrierCapabilitiesInit, CowSupply, CpuCount, ForkRamStrategy, HostFileVenue,
        OwedWorkBoundary, OwnerCopyReach, PrivateFileVenue, RingRecords, SharedFutexLocation,
        ThreadExecutors, VcpuBudget,
    };
    use core::num::{NonZeroU8, NonZeroU32, NonZeroU64};

    fn full_caps() -> CarrierCapabilities {
        CarrierCapabilities::new(CarrierCapabilitiesInit {
            executors: ThreadExecutors::RingScheduled,
            cpu_count: CpuCount::new(NonZeroU8::new(2).unwrap()),
            vcpu_budget: VcpuBudget::new(NonZeroU32::new(2).unwrap()),
            counter_frequency: carrick_guest_arch::CounterFrequency::new(
                NonZeroU64::new(1_000_000_000).unwrap(),
            ),
            process_fork: ProcessFork::Native,
            exec_venue: ExecVenue::NativeSuccessor,
            signal_delivery: SignalDelivery::Full,
            timer_delivery: TimerDelivery::Full,
            job_control: JobControl::Served,
            cow_supply: CowSupply::HostOnly,
            private_file_venue: PrivateFileVenue::HostEager,
            host_file_venue: HostFileVenue::RingService,
            owed_work_boundary: OwedWorkBoundary::ContinuationBoundary,
            ring_records: RingRecords::Accepted,
            shared_futex_location: SharedFutexLocation::Direct,
            fork_ram_strategy: ForkRamStrategy::Cow,
            owner_copy_reach: OwnerCopyReach::All,
        })
    }

    fn refusing_caps() -> CarrierCapabilities {
        CarrierCapabilities::new(CarrierCapabilitiesInit {
            executors: ThreadExecutors::RootOnly,
            cpu_count: CpuCount::new(NonZeroU8::MIN),
            vcpu_budget: VcpuBudget::new(NonZeroU32::MIN),
            counter_frequency: carrick_guest_arch::CounterFrequency::new(
                NonZeroU64::new(62_500_000).unwrap(),
            ),
            process_fork: ProcessFork::Refused,
            exec_venue: ExecVenue::Refused,
            signal_delivery: SignalDelivery::DefaultActionOnly,
            timer_delivery: TimerDelivery::Refused,
            job_control: JobControl::Refused,
            cow_supply: CowSupply::HostOnly,
            private_file_venue: PrivateFileVenue::HostEager,
            host_file_venue: HostFileVenue::Refused,
            owed_work_boundary: OwedWorkBoundary::ForwardOriginal,
            ring_records: RingRecords::Unrouted,
            shared_futex_location: SharedFutexLocation::Host,
            fork_ram_strategy: ForkRamStrategy::EagerCopy,
            owner_copy_reach: OwnerCopyReach::PortalAdmitted,
        })
    }

    #[test]
    fn full_carrier_refuses_none() {
        let caps = full_caps();
        assert_eq!(
            classify_capability_refusal(&caps, nr::CLONE, &[17, 0, 0, 0, 0, 0], |_| Some(0)),
            None
        );
        assert_eq!(
            classify_capability_refusal(&caps, nr::EXECVE, &[0x1000, 0, 0, 0, 0, 0], |_| Some(0)),
            None
        );
        assert_eq!(
            classify_capability_refusal(&caps, nr::TIMERFD_CREATE, &[1, 0, 0, 0, 0, 0], |_| {
                Some(0)
            }),
            None
        );
        assert_eq!(
            classify_capability_refusal(&caps, nr::RT_SIGACTION, &[10, 0x2000, 0, 8, 0, 0], |_| {
                Some(0x4000_0000)
            }),
            None
        );
        assert_eq!(
            classify_capability_refusal(
                &caps,
                nr::KILL,
                &[1, LINUX_SIGSTOP as u64, 0, 0, 0, 0],
                |_| Some(0)
            ),
            None
        );
    }

    #[test]
    fn refusing_carrier_classifies_each_family_and_preserves_thread_clone_and_sig_dfl() {
        let caps = refusing_caps();
        // Process fork refused; thread clone left for ThreadExecutors::RootOnly (EAGAIN).
        assert_eq!(
            classify_capability_refusal(&caps, nr::CLONE, &[17, 0, 0, 0, 0, 0], |_| Some(0)),
            Some(CapabilityRefusal::ProcessFork)
        );
        assert_eq!(
            classify_capability_refusal(
                &caps,
                nr::CLONE,
                &[LINUX_CLONE_THREAD | 17, 0, 0, 0, 0, 0],
                |_| Some(0)
            ),
            None
        );
        // Exec refused.
        assert_eq!(
            classify_capability_refusal(&caps, nr::EXECVE, &[0x1000, 0, 0, 0, 0, 0], |_| Some(0)),
            Some(CapabilityRefusal::ExecVenue)
        );
        assert_eq!(
            classify_capability_refusal(&caps, nr::EXECVEAT, &[0, 0x1000, 0, 0, 0, 0], |_| {
                Some(0)
            }),
            Some(CapabilityRefusal::ExecVenue)
        );
        // Timers refused.
        assert_eq!(
            classify_capability_refusal(&caps, nr::TIMERFD_CREATE, &[1, 0, 0, 0, 0, 0], |_| {
                Some(0)
            }),
            Some(CapabilityRefusal::TimerDelivery)
        );
        assert_eq!(
            classify_capability_refusal(&caps, nr::SETITIMER, &[0, 0x1000, 0, 0, 0, 0], |_| {
                Some(0)
            }),
            Some(CapabilityRefusal::TimerDelivery)
        );
        // Signal delivery: SIG_DFL/SIG_IGN allowed, custom handler refused, tkill refused.
        assert_eq!(
            classify_capability_refusal(&caps, nr::RT_SIGACTION, &[13, 0x2000, 0, 8, 0, 0], |_| {
                Some(LINUX_SIG_IGN)
            }),
            None
        );
        assert_eq!(
            classify_capability_refusal(&caps, nr::RT_SIGACTION, &[10, 0x2000, 0, 8, 0, 0], |_| {
                Some(0x4000_0000)
            }),
            Some(CapabilityRefusal::SignalDelivery)
        );
        assert_eq!(
            classify_capability_refusal(&caps, nr::TKILL, &[1, 0, 0, 0, 0, 0], |_| Some(0)),
            Some(CapabilityRefusal::SignalDelivery)
        );
    }

    #[test]
    fn job_control_refusal_triggers_even_with_full_signal_delivery() {
        let caps = CarrierCapabilities::new(CarrierCapabilitiesInit {
            executors: ThreadExecutors::RingScheduled,
            cpu_count: CpuCount::new(NonZeroU8::MIN),
            vcpu_budget: VcpuBudget::new(NonZeroU32::MIN),
            counter_frequency: carrick_guest_arch::CounterFrequency::new(
                NonZeroU64::new(1_000_000_000).unwrap(),
            ),
            process_fork: ProcessFork::Native,
            exec_venue: ExecVenue::NativeSuccessor,
            signal_delivery: SignalDelivery::Full,
            timer_delivery: TimerDelivery::Full,
            job_control: JobControl::Refused,
            cow_supply: CowSupply::HostOnly,
            private_file_venue: PrivateFileVenue::HostEager,
            host_file_venue: HostFileVenue::RingService,
            owed_work_boundary: OwedWorkBoundary::ForwardOriginal,
            ring_records: RingRecords::Accepted,
            shared_futex_location: SharedFutexLocation::Host,
            fork_ram_strategy: ForkRamStrategy::EagerCopy,
            owner_copy_reach: OwnerCopyReach::PortalAdmitted,
        });
        assert_eq!(
            classify_capability_refusal(
                &caps,
                nr::KILL,
                &[1, LINUX_SIGSTOP as u64, 0, 0, 0, 0],
                |_| Some(0)
            ),
            Some(CapabilityRefusal::JobControl)
        );
        assert_eq!(
            classify_capability_refusal(&caps, nr::KILL, &[1, 15, 0, 0, 0, 0], |_| Some(0)),
            None
        );
    }
}
