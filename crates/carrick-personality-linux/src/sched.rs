//! Linux futex decoding, timeout admission and completion values.
use crate::dispatch::FamilyCompletion;
use crate::entry::SyscallResult;
use crate::sleep::AbsoluteDeadline;
use carrick_core_abi::ReservationMm;
use carrick_guest_arch::{CounterTick, UserVa};
use carrick_syscall_abi::{
    LINUX_EFAULT, LINUX_EINVAL, LINUX_ESRCH, LINUX_SCHED_BATCH, LINUX_SCHED_DEADLINE,
    LINUX_SCHED_FIFO, LINUX_SCHED_IDLE, LINUX_SCHED_OTHER, LINUX_SCHED_OTHER_SLICE_BYTES,
    LINUX_SCHED_RR, LinuxErrno,
};

#[derive(Clone, Copy)]
pub struct FutexFrequency(u64);
impl FutexFrequency {
    pub const fn from_hz(hz: u64) -> Self {
        Self(hz)
    }
    pub const fn hz(self) -> u64 {
        self.0
    }
}
pub const SYS_FUTEX: usize = carrick_syscall_abi::nr::FUTEX.raw() as usize;
pub const FUTEX_WAIT_PRIVATE: u64 =
    carrick_syscall_abi::LINUX_FUTEX_WAIT | carrick_syscall_abi::LINUX_FUTEX_PRIVATE_FLAG;
pub const FUTEX_WAKE_PRIVATE: u64 =
    carrick_syscall_abi::LINUX_FUTEX_WAKE | carrick_syscall_abi::LINUX_FUTEX_PRIVATE_FLAG;
pub const FUTEX_WAIT_BITSET_PRIVATE: u64 =
    carrick_syscall_abi::LINUX_FUTEX_WAIT_BITSET | carrick_syscall_abi::LINUX_FUTEX_PRIVATE_FLAG;
pub const FUTEX_WAKE_BITSET_PRIVATE: u64 =
    carrick_syscall_abi::LINUX_FUTEX_WAKE_BITSET | carrick_syscall_abi::LINUX_FUTEX_PRIVATE_FLAG;
pub const FUTEX_WAIT_BITSET_PRIVATE_REALTIME: u64 =
    FUTEX_WAIT_BITSET_PRIVATE | carrick_syscall_abi::LINUX_FUTEX_CLOCK_REALTIME;
pub const EAGAIN: i64 = -11;
pub const ETIMEDOUT_RESULT: u64 = (-110_i64) as u64;

/// Authenticated queue identity of a non-private futex word (#2124, #4275).
///
/// Linux keys non-private futexes on `MAP_PRIVATE` memory by `(mm, va)` in a
/// domain distinct from `FUTEX_*_PRIVATE`, and non-private futexes on
/// `MAP_SHARED` memory by backing object `(st_dev, st_ino)` and byte offset.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SharedFutexClass {
    SharedPrivate,
    SharedObject {
        object: carrick_core_abi::HostFileObjectIdentity,
        offset: u64,
    },
}

impl SharedFutexClass {
    pub const fn queue_key(
        self,
        mm: ReservationMm,
        address: UserVa,
    ) -> Option<carrick_sched_core::FutexQueueKey> {
        match self {
            Self::SharedPrivate => {
                if address.raw() & 3 != 0 {
                    None
                } else {
                    Some(carrick_sched_core::FutexQueueKey::Mm {
                        mm: mm.raw(),
                        uaddr: address.raw() | 1,
                    })
                }
            }
            Self::SharedObject { object, offset } => {
                if offset & 3 != 0 {
                    None
                } else {
                    Some(carrick_sched_core::FutexQueueKey::SharedObject {
                        device: object.device(),
                        inode: object.inode(),
                        offset,
                    })
                }
            }
        }
    }
}

/// MM-scoped futex identity, distinct from the aligned address used for
/// guest memory access. Shared mappings require a different object authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MmFutexKey(u64);
/// Storage identity selected after authenticating the mapping. Linux keeps
/// PRIVATE operations separate from shared operations on private anonymous
/// storage (gVisor, Apache-2.0, pkg/sentry/kernel/futex/futex.go: KeyKind).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MmFutexMapping {
    Private,
    SharedPrivate,
}
impl MmFutexKey {
    pub fn for_mapping(address: UserVa, mapping: MmFutexMapping) -> Option<Self> {
        if address.raw() & 3 != 0 {
            return None;
        }
        let tag = match mapping {
            MmFutexMapping::Private => 0,
            MmFutexMapping::SharedPrivate => 1,
        };
        Some(Self(address.raw() | tag))
    }
    pub fn guest_address(self) -> UserVa {
        UserVa::new(self.0 & !3)
    }
    pub fn private(address: UserVa) -> Option<Self> {
        Self::for_mapping(address, MmFutexMapping::Private)
    }
    /// Linux distinguishes shared operations on private anonymous memory from
    /// PRIVATE operations (gVisor's KindSharedPrivate). This alignment bit is
    /// never passed back to a user-copy operation.
    pub fn shared_private(address: UserVa) -> Option<Self> {
        Self::for_mapping(address, MmFutexMapping::SharedPrivate)
    }
    pub fn scheduler_address(self) -> u64 {
        self.0
    }
}

/// Linux register arguments after the native adapter has captured them.
#[derive(Clone, Copy)]
pub struct FutexCall {
    pub args: [u64; 6],
}
impl FutexCall {
    /// A shared operation can use an MM key only after the memory owner
    /// authenticates private anonymous storage. Keep this candidate separate
    /// from admission: shared mappings require their own object authority.
    ///
    /// Every shared spelling of an admitted PRIVATE op is a candidate. glibc's
    /// `pthread_join` waits on the clear-child-tid word with a shared
    /// `FUTEX_WAIT_BITSET | FUTEX_CLOCK_REALTIME` (#2124); refusing it ends in
    /// ENOSYS, which glibc treats as fatal.
    pub fn shared_private_candidate(mut self) -> Option<Self> {
        match self.args[1] | 128 {
            FUTEX_WAIT_PRIVATE
            | FUTEX_WAKE_PRIVATE
            | FUTEX_WAIT_BITSET_PRIVATE
            | FUTEX_WAKE_BITSET_PRIVATE
            | FUTEX_WAIT_BITSET_PRIVATE_REALTIME
                if self.args[1] & 128 == 0 => {}
            _ => return None,
        }
        self.args[1] |= 128;
        self.admitted().then_some(self)
    }
    /// Whether this is a wake spelling (private or shared, plain or bitset):
    /// the one classification every venue uses.
    pub fn is_wake(self) -> bool {
        let private = self.args[1] | 128;
        private == FUTEX_WAKE_PRIVATE || private == FUTEX_WAKE_BITSET_PRIVATE
    }
    pub fn admitted(self) -> bool {
        match self.args[1] {
            // Every private wait spelling is admitted whatever its operands:
            // [`serve_futex`] answers a misaligned word or an empty bitset
            // EINVAL after it reads and validates a supplied timeout, as
            // Linux does (EFAULT or EINVAL for the timespec first). Declining
            // one answers a native child ENOSYS instead (#1850, #3174).
            //
            // A bitset wait's timeout is an absolute deadline on the clock its
            // op names: MONOTONIC, or REALTIME with FUTEX_CLOCK_REALTIME
            // (glibc's pthread_cond_timedwait, sem_timedwait and timed locks;
            // an ENOSYS answer aborts them, #3174). With no timeout the clock
            // selector has no effect: glibc sem_wait supplies CLOCK_REALTIME
            // even for an indefinite wait.
            FUTEX_WAIT_PRIVATE | FUTEX_WAIT_BITSET_PRIVATE | FUTEX_WAIT_BITSET_PRIVATE_REALTIME => {
                true
            }
            _ if self.args[0] & 3 != 0 => false,
            FUTEX_WAKE_PRIVATE => self.args[2] as i32 > 0,
            FUTEX_WAKE_BITSET_PRIVATE => self.args[2] as i32 > 0 && self.args[5] as u32 != 0,
            _ => false,
        }
    }
}

/// Whether AArch64 `ordinal` with these argument registers is a futex call
/// the ring guarantees to finish: an admitted private wake, which
/// [`serve_futex`] always serves ([`FutexVenue::wake`] has no decline). Its
/// forward is an invariant break for a task with no host route, never an
/// unported call (#1941: a fork child's declined wake was answered a
/// counted ENOSYS). An admitted wait is not covered: it may still decline
/// (a timed wait where the venue refuses one, an exhausted futex-entry
/// pool) and keeps the counted refusal.
pub fn ring_owned_futex(ordinal: carrick_guest_arch::NativeOrdinal, args: [u64; 6]) -> bool {
    ordinal.raw() == SYS_FUTEX as u64
        && matches!(args[1], FUTEX_WAKE_PRIVATE | FUTEX_WAKE_BITSET_PRIVATE)
        && FutexCall { args }.admitted()
}

/// Custody of the original expiry while the futex operand waits for its owner.
/// This is moved with the operation; it is never stored in a register save area.
/// The expiry is already a counter tick, converted once at entry from a
/// relative timeout or an absolute deadline, so a retry never re-reads a
/// clock or the guest's timespec.
pub struct RelativeFutexWait {
    pub deadline: CounterTick,
}

/// Why a venue could not read a guest timeout word for [`serve_futex`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UserReadRefusal {
    /// The guest cannot read the address: Linux answers EFAULT, in ring.
    Fault,
    /// The bytes are not available yet. The venue has retained the guest
    /// copy request and reruns the exact syscall once it is resolved; policy
    /// leaves the call to that continuation.
    Pending,
}

/// Native context and clock hooks over the existing wait owner. No new wait
/// ledger or runnable graph is created by this Linux client.
pub trait FutexVenue {
    type Served;
    fn mm(&self) -> Option<ReservationMm>;
    fn timed_wait_allowed(&self) -> bool;
    /// One little-endian word of a supplied timespec. Every venue tells a
    /// fault from "not yet": a fault is EFAULT on every ISA, never a decline.
    fn read_u64(&mut self, address: UserVa) -> Result<u64, UserReadRefusal>;
    fn frequency(&self) -> FutexFrequency;
    fn now(&self) -> CounterTick;
    /// The zone's published realtime calibration (`CLOCK_REALTIME` minus the
    /// counter epoch), which `clock_gettime(CLOCK_REALTIME)` adds in ring.
    /// `None` leaves a `FUTEX_CLOCK_REALTIME` deadline unserved, never
    /// converted on a guessed epoch.
    fn realtime_offset(&self) -> Option<u64>;
    fn retained_deadline(&self) -> Option<CounterTick> {
        None
    }
    fn invalid(&mut self, result: SyscallResult) -> Option<Self::Served>;

    /// An admitted wake always finishes in the venue: no `None` to decline
    /// it with (#1941; a declined wake forwarded, and a ring-owned fork
    /// child's forward answers ENOSYS).
    fn wake(&mut self, mm: ReservationMm, address: UserVa, bitset: u32, limit: u32)
    -> Self::Served;
    fn wait(&mut self, wait: FutexWait) -> Option<Self::Served>;
}

pub struct FutexWait {
    pub mm: ReservationMm,
    pub address: UserVa,
    pub bitset: u32,
    pub expected: u32,
    pub deadline: Option<CounterTick>,
    pub mismatch_result: SyscallResult,
    pub timeout_result: SyscallResult,
}

impl FutexWait {
    /// Whether this wait's deadline has passed at `now` (the zone timer's
    /// own rule: a deadline at or before the counter has expired). Once the
    /// word matches, an expired wait answers ETIMEDOUT without parking, so
    /// neither a pending signal (EINTR) nor a racing wake can claim it
    /// (#3174).
    pub fn expired_at(&self, now: CounterTick) -> bool {
        self.deadline
            .is_some_and(|deadline| deadline.raw() <= now.raw())
    }
}

pub fn serve_futex<V: FutexVenue>(call: FutexCall, venue: &mut V) -> Option<V::Served> {
    let mm = venue.mm()?;
    if !call.admitted() {
        return None;
    }
    let [address, op, expected, timeout, _, mask] = call.args;
    let address = UserVa::new(address);
    let bitset = if matches!(op, FUTEX_WAIT_PRIVATE | FUTEX_WAKE_PRIVATE) {
        u32::MAX
    } else {
        mask as u32
    };
    let operands_invalid = address.raw() & 3 != 0 || bitset == 0;
    let einval = SyscallResult::new(LINUX_EINVAL.guest_retval());
    if call.is_wake() {
        if operands_invalid {
            return venue.invalid(einval);
        }
        return Some(venue.wake(mm, address, bitset, expected as i32 as u32));
    }
    // Linux copies and validates a supplied timeout before it looks at the
    // word's operands: an unreadable timespec is EFAULT and a malformed one
    // EINVAL, whatever the word and mask (futex(2)). A retained deadline was
    // read and validated on the call's first entry.
    let retained = venue.retained_deadline();
    let supplied = if retained.is_none() && timeout != 0 {
        let read = |venue: &mut V, at: u64| match venue.read_u64(UserVa::new(at)) {
            Ok(word) => Ok(word as i64),
            Err(UserReadRefusal::Fault) => {
                Err(venue.invalid(SyscallResult::new(LINUX_EFAULT.guest_retval())))
            }
            Err(UserReadRefusal::Pending) => Err(None),
        };
        let secs = match read(venue, timeout) {
            Ok(secs) => secs,
            Err(served) => return served,
        };
        let nanos = match read(venue, timeout.wrapping_add(8)) {
            Ok(nanos) => nanos,
            Err(served) => return served,
        };
        if secs < 0 || !(0..1_000_000_000).contains(&nanos) {
            return venue.invalid(einval);
        }
        Some((secs, nanos))
    } else {
        None
    };
    if operands_invalid {
        return venue.invalid(einval);
    }
    let deadline = if let Some(deadline) = retained {
        Some(deadline)
    } else if let Some((secs, nanos)) = supplied {
        if !venue.timed_wait_allowed() {
            return None;
        }
        let realtime_offset = venue.realtime_offset();
        if op == FUTEX_WAIT_BITSET_PRIVATE_REALTIME && realtime_offset.is_none() {
            return None;
        }
        let hz = venue.frequency().hz();
        let total = (secs as u64)
            .saturating_mul(1_000_000_000)
            .saturating_add(nanos as u64);
        match op {
            // FUTEX_WAIT's timeout is relative to now.
            FUTEX_WAIT_PRIVATE => {
                let nanos_ticks =
                    (u128::from(nanos as u64) * u128::from(hz) / 1_000_000_000) as u64;
                let ticks = (secs as u64).saturating_mul(hz).saturating_add(nanos_ticks);
                Some(CounterTick::new(
                    venue.now().raw().saturating_add(ticks).max(1),
                ))
            }
            FUTEX_WAIT_BITSET_PRIVATE => AbsoluteDeadline::Monotonic(total).counter_tick(hz, None),
            _ => AbsoluteDeadline::Realtime(total).counter_tick(hz, realtime_offset),
        }
    } else {
        None
    };
    venue.wait(FutexWait {
        mm,
        address,
        bitset,
        expected: expected as u32,
        deadline,
        mismatch_result: SyscallResult::new(EAGAIN),
        timeout_result: SyscallResult::new(ETIMEDOUT_RESULT as i64),
    })
}

pub fn is_served_futex_op(ordinal: u64, args: [u64; 6]) -> bool {
    ordinal == SYS_FUTEX as u64 && FutexCall { args }.admitted()
}

/// Scheduling calls served directly in-ring.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SchedCall {
    Yield,
    GetPriorityMax,
    GetPriorityMin,
    RrGetInterval,
    SetAffinity,
    GetAffinity,
}

/// Execution venue and guest memory access for in-ring scheduling operations.
pub trait SchedVenue {
    fn argument(&self, index: usize) -> u64;
    /// Rotate a runnable sibling owned by the in-ring scheduler. Yield with
    /// no runnable sibling is a successful in-ring no-op on every ISA.
    fn yield_current(&mut self) -> FamilyCompletion {
        FamilyCompletion::Complete(0)
    }
    fn current_pid(&self) -> Option<u32> {
        None
    }
    /// None means this lane has no namespace process authority.
    fn pid_exists(&self, pid: u32) -> Option<bool> {
        self.current_pid()
            .filter(|current| *current == pid)
            .map(|_| true)
    }
    fn copy_out(&mut self, dst: UserVa, src: &[u8]) -> bool;
    fn copy_in(&mut self, src: UserVa, dst: &mut [u8]) -> bool;
    fn guest_cpu_count(&self) -> usize;
    fn current_cpu(&self) -> Option<u32> {
        None
    }
    fn current_tid(&self) -> Option<u32> {
        None
    }
    fn get_affinity(&self, pid: u32) -> Result<carrick_core::affinity::CpuAffinity, LinuxErrno>;
    /// Resolve and authorize the target before intersecting the requested mask.
    /// Return the effective mask installed by the task owner.
    fn set_affinity(
        &mut self,
        pid: u32,
        mask: carrick_core::affinity::CpuAffinity,
    ) -> Result<carrick_core::affinity::CpuAffinity, LinuxErrno>;
}

pub fn sched_priority_min(policy: i32) -> Result<i64, LinuxErrno> {
    match policy {
        LINUX_SCHED_OTHER | LINUX_SCHED_BATCH | LINUX_SCHED_IDLE | LINUX_SCHED_DEADLINE => Ok(0),
        LINUX_SCHED_FIFO | LINUX_SCHED_RR => Ok(1),
        _ => Err(LINUX_EINVAL),
    }
}

pub fn sched_priority_max(policy: i32) -> Result<i64, LinuxErrno> {
    match policy {
        LINUX_SCHED_OTHER | LINUX_SCHED_BATCH | LINUX_SCHED_IDLE | LINUX_SCHED_DEADLINE => Ok(0),
        LINUX_SCHED_FIFO | LINUX_SCHED_RR => Ok(99),
        _ => Err(LINUX_EINVAL),
    }
}

pub fn serve_sched(call: SchedCall, venue: &mut dyn SchedVenue) -> FamilyCompletion {
    match call {
        SchedCall::Yield => venue.yield_current(),
        SchedCall::GetPriorityMax => {
            let policy = venue.argument(0) as i32;
            match sched_priority_max(policy) {
                Ok(max) => FamilyCompletion::Complete(max),
                Err(err) => FamilyCompletion::Complete(err.guest_retval()),
            }
        }
        SchedCall::GetPriorityMin => {
            let policy = venue.argument(0) as i32;
            match sched_priority_min(policy) {
                Ok(min) => FamilyCompletion::Complete(min),
                Err(err) => FamilyCompletion::Complete(err.guest_retval()),
            }
        }
        SchedCall::RrGetInterval => {
            let pid = venue.argument(0) as i32;
            let interval = venue.argument(1);
            if pid < 0 {
                return FamilyCompletion::Complete(LINUX_EINVAL.guest_retval());
            }
            if interval == 0 {
                return FamilyCompletion::Complete(LINUX_EFAULT.guest_retval());
            }
            if pid != 0 {
                match venue.pid_exists(pid as u32) {
                    Some(true) => {}
                    Some(false) => return FamilyCompletion::Complete(LINUX_ESRCH.guest_retval()),
                    None => return FamilyCompletion::Forward,
                }
            }
            // Like lifecycle output copies, an unavailable exact copy declines;
            // it does not establish that the guest address is invalid.
            if !venue.copy_out(UserVa::new(interval), &LINUX_SCHED_OTHER_SLICE_BYTES) {
                return FamilyCompletion::Forward;
            }
            FamilyCompletion::Complete(0)
        }
        SchedCall::GetAffinity => {
            let pid_raw = venue.argument(0);
            let size = venue.argument(1) as usize;
            let mask_ptr = venue.argument(2);
            if (pid_raw as i64) < 0 || pid_raw > u32::MAX as u64 {
                return FamilyCompletion::Complete(LINUX_ESRCH.guest_retval());
            }
            let pid = pid_raw as u32;
            let ncpu = venue.guest_cpu_count();
            let kernel_bytes = carrick_core::affinity::kernel_cpumask_bytes(ncpu);
            if !carrick_core::affinity::validate_getaffinity_size(size, ncpu) {
                return FamilyCompletion::Complete(LINUX_EINVAL.guest_retval());
            }
            let mask = match venue.get_affinity(pid) {
                Ok(m) => m,
                Err(err) => return FamilyCompletion::Complete(err.guest_retval()),
            };
            let mut buf = [0u8; 128];
            let write_len = kernel_bytes.min(buf.len());
            carrick_core::affinity::affinity_write_bytes(mask.words(), &mut buf[..write_len]);
            if !venue.copy_out(UserVa::new(mask_ptr), &buf[..write_len]) {
                return FamilyCompletion::Complete(LINUX_EFAULT.guest_retval());
            }
            FamilyCompletion::Complete(kernel_bytes as i64)
        }
        SchedCall::SetAffinity => {
            let pid_raw = venue.argument(0);
            let size = venue.argument(1) as usize;
            let mask_ptr = venue.argument(2);
            if (pid_raw as i64) < 0 || pid_raw > u32::MAX as u64 {
                return FamilyCompletion::Complete(LINUX_ESRCH.guest_retval());
            }
            let pid = pid_raw as u32;
            let ncpu = venue.guest_cpu_count();
            let kernel_bytes = carrick_core::affinity::kernel_cpumask_bytes(ncpu);
            let read_len = size.min(kernel_bytes);
            let mut buf = [0u8; 128];
            if read_len != 0 && !venue.copy_in(UserVa::new(mask_ptr), &mut buf[..read_len]) {
                return FamilyCompletion::Complete(LINUX_EFAULT.guest_retval());
            }
            let requested = carrick_core::affinity::CpuAffinity::from_bytes(&buf[..read_len]);
            match venue.set_affinity(pid, requested) {
                Ok(effective) => {
                    let is_caller = pid == 0 || venue.current_tid() == Some(pid);
                    if is_caller
                        && let Some(cpu) = venue.current_cpu()
                        && !effective.is_allowed(cpu)
                    {
                        return FamilyCompletion::CompleteWithWork(0);
                    }
                    FamilyCompletion::Complete(0)
                }
                Err(err) => FamilyCompletion::Complete(err.guest_retval()),
            }
        }
    }
}
