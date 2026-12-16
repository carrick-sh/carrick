use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::Arc;
use std::time::Duration;

use carrick_abi::{
    LINUX_EAGAIN, LINUX_EFAULT, LINUX_EINTR, LinuxErrno, SigBlockMask, SigSet, WaitSigMask,
};
use carrick_guest_mem::{
    CurrentMmMemory, Gpa, GuestMemory, GuestVa, MemoryError, SharedFutexLocation,
};
use carrick_hal::HostAliasBacking;

use super::sysv::SysvWaitState;
use super::wait_authority::WaitFds;
use carrick_vfs::errno::HostSyscallResult;

use super::{GuestPtr, HostAliasTransaction};

#[derive(Debug)]
pub struct PinnedHostFd {
    fd: OwnedFd,
}

impl PinnedHostFd {
    pub(crate) fn new(fd: i32) -> Result<Self, LinuxErrno> {
        let duped = unsafe { libc::dup(fd) };
        if duped < 0 {
            let host = std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EMFILE);
            return Err(crate::host_to_linux_errno(host));
        }
        // SAFETY: `duped` is a valid open descriptor from a successful `libc::dup`.
        let owned = unsafe { OwnedFd::from_raw_fd(duped) };
        Ok(Self { fd: owned })
    }

    pub(crate) fn as_raw_fd(&self) -> i32 {
        self.fd.as_raw_fd()
    }
}

impl PartialEq for PinnedHostFd {
    fn eq(&self, other: &Self) -> bool {
        self.as_raw_fd() == other.as_raw_fd()
    }
}

impl Eq for PinnedHostFd {}

/// Exact write target retained across a blocking-write continuation.
///
/// A host target owns a duplicated descriptor. An in-memory-pipe target owns
/// both the exact writer description's functional reference and the readiness
/// fd which represents that pipe's writable level. Neither variant ever
/// resolves a numeric guest fd after the syscall has parked.
#[derive(Clone)]
pub enum BlockingWriteTarget {
    Host(Arc<PinnedHostFd>),
    InMemoryPipe(Arc<crate::dispatch::fs::pipe::PipeWriteEndpointLease>),
    EventFd(Arc<EventFdWriteLease>),
}

/// Captured value and functional description lifetime for a parked eventfd write.
#[derive(Debug)]
pub struct EventFdWriteLease {
    state: Arc<super::fd_table::EventFdState>,
    _description: crate::kernel::objects::FileDescriptionFdLease,
}

impl PartialEq for BlockingWriteTarget {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Host(left), Self::Host(right)) => left == right,
            (Self::InMemoryPipe(left), Self::InMemoryPipe(right)) => Arc::ptr_eq(left, right),
            (Self::EventFd(left), Self::EventFd(right)) => Arc::ptr_eq(left, right),
            _ => false,
        }
    }
}

impl Eq for BlockingWriteTarget {}

#[derive(Clone, PartialEq, Eq, ::serde::Serialize)]
pub struct BlockingWrite {
    #[serde(skip_serializing)]
    pub(in crate::dispatch) target: BlockingWriteTarget,
    #[serde(skip_serializing)]
    pub(in crate::dispatch) bytes: Vec<u8>,
    /// Bytes already committed by earlier segments of the same writev call.
    /// `offset` is relative to `bytes`; Linux receives their sum.
    pub(in crate::dispatch) committed_prefix: usize,
    pub(in crate::dispatch) offset: usize,
    pub(in crate::dispatch) tid: crate::thread::ThreadId,
    pub(in crate::dispatch) sigpipe_on_epipe: bool,
}

impl BlockingWrite {
    pub(crate) fn from_vec(
        host_fd: i32,
        bytes: Vec<u8>,
        offset: usize,
        tid: crate::thread::ThreadId,
        sigpipe_on_epipe: bool,
    ) -> Result<Self, LinuxErrno> {
        Ok(Self {
            target: BlockingWriteTarget::Host(Arc::new(PinnedHostFd::new(host_fd)?)),
            bytes,
            offset,
            committed_prefix: 0,
            tid,
            sigpipe_on_epipe,
        })
    }

    pub fn poll_fd(&self) -> Option<i32> {
        match &self.target {
            BlockingWriteTarget::Host(host_fd) => Some(host_fd.as_raw_fd()),
            BlockingWriteTarget::InMemoryPipe(endpoint) => Some(endpoint.readiness_fd().raw()),
            BlockingWriteTarget::EventFd(_) => None,
        }
    }

    pub fn poll_events(&self) -> i16 {
        match &self.target {
            BlockingWriteTarget::Host(_) => libc::POLLOUT,
            BlockingWriteTarget::InMemoryPipe(_) => libc::POLLIN,
            BlockingWriteTarget::EventFd(_) => 0,
        }
    }

    pub fn wait_queue(&self) -> Option<Arc<crate::kernel::WaitQueue>> {
        match &self.target {
            BlockingWriteTarget::EventFd(endpoint) => Some(Arc::clone(&endpoint.state.wait_queue)),
            _ => None,
        }
    }

    pub(crate) fn eventfd(
        state: Arc<super::fd_table::EventFdState>,
        description: crate::kernel::objects::FileDescriptionFdLease,
        value: u64,
        tid: crate::thread::ThreadId,
    ) -> Self {
        Self {
            target: BlockingWriteTarget::EventFd(Arc::new(EventFdWriteLease {
                state,
                _description: description,
            })),
            bytes: value.to_ne_bytes().to_vec(),
            offset: 0,
            committed_prefix: 0,
            tid,
            sigpipe_on_epipe: false,
        }
    }

    pub fn offset(&self) -> usize {
        self.committed_prefix.saturating_add(self.offset)
    }

    pub fn tid(&self) -> crate::thread::ThreadId {
        self.tid
    }

    pub fn sigpipe_on_epipe(&self) -> bool {
        self.sigpipe_on_epipe
    }

    pub(crate) fn in_memory_pipe(
        endpoint: Arc<crate::dispatch::fs::pipe::PipeWriteEndpointLease>,
        bytes: Vec<u8>,
        offset: usize,
        tid: crate::thread::ThreadId,
        sigpipe_on_epipe: bool,
    ) -> Self {
        Self {
            target: BlockingWriteTarget::InMemoryPipe(endpoint),
            bytes,
            offset,
            committed_prefix: 0,
            tid,
            sigpipe_on_epipe,
        }
    }

    /// Extend an in-memory pipe continuation with staged writev bytes, then
    /// retain only the aggregate prefix that the pipe copy completed before a
    /// later guest-memory fault. `boundary` is the guest-visible byte count
    /// from the start of this writev call.
    pub(crate) fn with_in_memory_pipe_writev_boundary(
        mut self,
        tail: Vec<u8>,
        committed_prefix: usize,
        boundary: usize,
    ) -> Self {
        debug_assert!(matches!(self.target, BlockingWriteTarget::InMemoryPipe(_)));
        self.bytes.extend_from_slice(&tail);
        self.committed_prefix = committed_prefix;
        // `offset` has already been published to the pipe and cannot be
        // undone. The boundary can otherwise cut the parked current iovec as
        // well as later staged vectors.
        let retained = boundary
            .saturating_sub(committed_prefix)
            .max(self.offset)
            .min(self.bytes.len());
        self.bytes.truncate(retained);
        self
    }

    pub(crate) fn with_writev_tail(mut self, tail: Vec<u8>, committed_prefix: usize) -> Self {
        self.bytes.extend_from_slice(&tail);
        self.committed_prefix = committed_prefix;
        self
    }

    #[cfg(any(test, feature = "test-support"))]
    #[allow(dead_code)]
    pub fn for_tests(
        host_fd: i32,
        bytes: Vec<u8>,
        offset: usize,
        tid: crate::thread::ThreadId,
        sigpipe_on_epipe: bool,
    ) -> Result<Self, LinuxErrno> {
        Self::from_vec(host_fd, bytes, offset, tid, sigpipe_on_epipe)
    }
}

impl std::fmt::Debug for BlockingWrite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlockingWrite")
            .field("poll_fd", &self.poll_fd())
            .field("bytes_len", &self.bytes.len())
            .field("offset", &self.offset())
            .field("tid", &self.tid)
            .field("sigpipe_on_epipe", &self.sigpipe_on_epipe)
            .finish()
    }
}

/// A parked `F_SETLKW`/`F_OFD_SETLKW`. Every record lock is arbitrated by
/// carrick's own logical table keyed on the guest's task/description identity;
/// the host `fcntl` transport was the retired lanes' answer, where one guest
/// process was one host process and the host kernel could own the arbitration.
#[derive(Clone, PartialEq, Eq, ::serde::Serialize)]
pub struct BlockingRecordLock {
    #[serde(skip_serializing)]
    pub(in crate::dispatch) logical: super::fs::LogicalLockWait,
}

impl BlockingRecordLock {
    #[cfg(any(test, feature = "test-support"))]
    pub fn logical(wait: super::fs::LogicalRecordLockWait) -> Self {
        Self::logical_lock(super::fs::LogicalLockWait::Record { wait, _lease: None })
    }

    pub(in crate::dispatch) fn logical_lock(wait: super::fs::LogicalLockWait) -> Self {
        Self { logical: wait }
    }
}

impl std::fmt::Debug for BlockingRecordLock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlockingRecordLock")
            .field("logical", &self.logical)
            .finish()
    }
}

pub enum BlockingWriteStep {
    Done(DispatchOutcome),
    Wait,
}

pub fn drive_blocking_write(
    write: &mut BlockingWrite,
    host_signal: &dyn carrick_hal::HostSignalBridge,
) -> BlockingWriteStep {
    // Copy the target handle before mutating progress.  A parked continuation
    // owns this handle, so the clone keeps the same descriptor/endpoint
    // authority without borrowing `write.target` across the progress update.
    match write.target.clone() {
        BlockingWriteTarget::Host(host_fd) => {
            drive_host_blocking_write(write, &host_fd, host_signal)
        }
        BlockingWriteTarget::InMemoryPipe(endpoint) => {
            drive_in_memory_pipe_write(write, &endpoint, host_signal)
        }
        BlockingWriteTarget::EventFd(endpoint) => {
            while write.offset < write.bytes.len() {
                let Some(bytes) = write.bytes.get(write.offset..write.offset + 8) else {
                    return BlockingWriteStep::Done(DispatchOutcome::errno(
                        carrick_abi::LINUX_EINVAL,
                    ));
                };
                let Ok(bytes) = <[u8; 8]>::try_from(bytes) else {
                    return BlockingWriteStep::Done(DispatchOutcome::errno(
                        carrick_abi::LINUX_EINVAL,
                    ));
                };
                match endpoint.state.write_value(u64::from_ne_bytes(bytes)) {
                    Ok(()) => write.offset += 8,
                    Err(LINUX_EAGAIN) => return BlockingWriteStep::Wait,
                    Err(errno) => {
                        return BlockingWriteStep::Done(if write.offset() == 0 {
                            DispatchOutcome::errno(errno)
                        } else {
                            DispatchOutcome::returned_len_or_errno(write.offset())
                        });
                    }
                }
            }
            BlockingWriteStep::Done(DispatchOutcome::returned_len_or_errno(write.offset()))
        }
    }
}

fn drive_host_blocking_write(
    write: &mut BlockingWrite,
    host_fd: &Arc<PinnedHostFd>,
    host_signal: &dyn carrick_hal::HostSignalBridge,
) -> BlockingWriteStep {
    loop {
        if write.offset >= write.bytes.len() {
            return BlockingWriteStep::Done(DispatchOutcome::returned_len_or_errno(
                write.committed_prefix + write.bytes.len(),
            ));
        }
        // BLOCKING-IO-OK: BlockingWrite pins a dup of a host fd that was
        // adopted non-blocking before the handoff; EAGAIN returns Wait below.
        let n = unsafe {
            libc::write(
                host_fd.as_raw_fd(),
                write.bytes[write.offset..].as_ptr() as *const _,
                write.bytes.len() - write.offset,
            )
        };
        crate::probes::host_pipe_io(host_fd.as_raw_fd(), 1, n as i64);
        if let Err(errno) = n.host_syscall_errno() {
            if errno == LINUX_EAGAIN || errno == LINUX_EINTR {
                if host_signal.claim_unblocked_pending_for(write.tid.raw(), SigBlockMask::NONE) {
                    return BlockingWriteStep::Done(DispatchOutcome::returned_len_or_errno(
                        write.offset(),
                    ));
                }
                return BlockingWriteStep::Wait;
            }
            if write.offset() > 0 {
                return BlockingWriteStep::Done(DispatchOutcome::returned_len_or_errno(
                    write.offset(),
                ));
            }
            return BlockingWriteStep::Done(DispatchOutcome::Errno { errno });
        }
        if n == 0 {
            return BlockingWriteStep::Done(DispatchOutcome::returned_len_or_errno(write.offset()));
        }
        write.offset += n as usize;
        if write.offset >= write.bytes.len() {
            return BlockingWriteStep::Done(DispatchOutcome::returned_len_or_errno(
                write.committed_prefix + write.bytes.len(),
            ));
        }
        if host_signal.claim_unblocked_pending_for(write.tid.raw(), SigBlockMask::NONE) {
            return BlockingWriteStep::Done(DispatchOutcome::returned_len_or_errno(write.offset()));
        }
    }
}

fn drive_in_memory_pipe_write(
    write: &mut BlockingWrite,
    endpoint: &Arc<crate::dispatch::fs::pipe::PipeWriteEndpointLease>,
    host_signal: &dyn carrick_hal::HostSignalBridge,
) -> BlockingWriteStep {
    if write.offset >= write.bytes.len() {
        return BlockingWriteStep::Done(DispatchOutcome::returned_len_or_errno(
            write.committed_prefix + write.bytes.len(),
        ));
    }

    let pipe = endpoint.pipe();
    let chunk = match pipe.write_bytes(&write.bytes[write.offset..]) {
        Ok(chunk) => chunk,
        Err(carrick_abi::LINUX_EAGAIN) => return BlockingWriteStep::Wait,
        Err(errno) => {
            return BlockingWriteStep::Done(if write.offset() == 0 {
                DispatchOutcome::errno(errno)
            } else {
                DispatchOutcome::returned_len_or_errno(write.offset())
            });
        }
    };
    write.offset += chunk;
    endpoint.publish_progress(chunk);
    if write.offset >= write.bytes.len() {
        BlockingWriteStep::Done(DispatchOutcome::returned_len_or_errno(
            write.committed_prefix + write.bytes.len(),
        ))
    } else if host_signal.claim_unblocked_pending_for(write.tid.raw(), SigBlockMask::NONE) {
        BlockingWriteStep::Done(DispatchOutcome::returned_len_or_errno(write.offset()))
    } else {
        BlockingWriteStep::Wait
    }
}

pub fn drive_blocking_record_lock(
    lock: &BlockingRecordLock,
    host_signal: &dyn carrick_hal::HostSignalBridge,
) -> DispatchOutcome {
    match lock.logical.acquire(host_signal) {
        Ok(()) => DispatchOutcome::Returned { value: 0 },
        Err(errno) => DispatchOutcome::errno(errno),
    }
}

pub enum BlockingRecordLockStep {
    Done(DispatchOutcome),
    Wait,
}

/// Nonblocking record-lock progress for the shared continuation reactor.
/// Unlike `drive_blocking_record_lock`, this never issues F_SETLKW and never
/// parks the reactor thread behind a guest-owned lock.
pub(crate) fn try_drive_blocking_record_lock(lock: &BlockingRecordLock) -> BlockingRecordLockStep {
    match lock.logical.try_acquire() {
        Ok(()) => BlockingRecordLockStep::Done(DispatchOutcome::Returned { value: 0 }),
        Err(errno) if errno == LINUX_EAGAIN => BlockingRecordLockStep::Wait,
        Err(errno) => BlockingRecordLockStep::Done(DispatchOutcome::Errno { errno }),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ::serde::Serialize)]
pub struct SharedFutexTarget {
    pub location: SharedFutexLocation,
    pub waiter_key: usize,
}

impl SharedFutexTarget {
    #[inline]
    pub const fn new(location: SharedFutexLocation, waiter_key: usize) -> Self {
        Self {
            location,
            waiter_key,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, ::serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FdWaitCompletion {
    /// Plain fd wait completion semantics.
    Fd { on_timeout: i64 },
    /// Serviced by `poll(2)` instead of the runtime's per-thread kqueue.
    /// This is for epoll's backing kqueue fd:
    /// polling a kqueue fd observes pending epoll events without consuming
    /// them, so the runtime can re-dispatch `epoll_pwait` and let that call
    /// drain the epoll instance kqueue normally.
    Poll { on_timeout: i64 },
    /// Like [`DispatchOutcome::WaitOnFds`] but for `select`/`pselect6`, whose fd-set bitmaps are
    /// BOTH input and output (unlike `poll`'s separate `events`/`revents`).
    /// The handler therefore leaves the guest fd-sets UNMODIFIED across the
    /// wait, so:
    ///
    /// - a `Ready` re-dispatch re-reads the original input sets and reports
    ///   the now-ready fds (a fd that becomes ready *during* the block — the
    ///   primary use of select — is found correctly), and
    /// - an `Interrupted` (EINTR) return leaves the sets unmodified, exactly
    ///   as Linux specifies on signal interruption.
    ///
    /// Only `TimedOut` must present zeroed sets (select returns 0 with empty
    /// sets), which the runtime does by zeroing each `clear_on_timeout`
    /// `(guest_addr, byte_len)` range before completing the syscall with 0.
    /// `on_timeout` is implicitly 0 (a select timeout means "no fds ready").
    Select { clear_on_timeout: Vec<(u64, usize)> },
}

/// What one dispatched syscall asks of the execution backend.
///
/// Every variant carries a `Backend:` line stating that obligation; the
/// `carrick-kernel` README tabulates the same set. Most variants are "write
/// this value back", the rest are work only the execution lane can do (create
/// a task, replace an address space, touch a vCPU) or a wait the kernel owns.
///
/// # The blocking-outcome contract
///
/// [`crate::kernel::continuation::is_blocking_dispatch_outcome`] names the
/// variants that mean "this task must wait". A backend must NOT park its host
/// worker on one: hand the owned outcome to
/// [`crate::kernel::continuation::BlockedContinuation::from_dispatch_outcome`]
/// with a capture taken from the task's execution lease, release the execution
/// lease, and re-enter the task when the continuation completes or asks for a
/// re-dispatch. A bounded executor pool full of parked workers cannot run the
/// task that would wake them, and a wait that re-parks must keep the exact
/// description, offset and completion authority it started with — restarting a
/// partially completed operation from zero corrupts the stream.
#[derive(Debug, PartialEq, Eq, ::serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DispatchOutcome {
    /// A retained output operation transfers its single memory dependency.
    OutputSuspended(
        #[serde(skip_serializing)]
        Box<crate::kernel::continuation::output::SuspendedOutputCompletion>,
    ),
    /// A vector pipe read retains its exact endpoint and byte cursor.
    PipeReadSuspended(#[serde(skip_serializing)] Box<super::SuspendedPipeRead>),
    /// A write retains its exact destination and owner copy-in transfer while
    /// the runtime parks the syscall completion on the reported memory wait.
    WriteCopyInSuspended(#[serde(skip_serializing)] Box<super::OwnedWriteCopyIn>),
    /// Backend: park on the exact memory dependency and resume the retained
    /// timespec copy before creating the sleep's timed continuation.
    SleepCopyInSuspended(#[serde(skip_serializing)] Box<super::OwnedSleepCopyIn>),
    /// Another party holds an IPC lock this operation needs. Nothing was
    /// lost or published: the exact operation (and any progress, such as a
    /// pipe already created with some readiness lanes bound) is retained.
    /// Never an errno, never fatal, never interruptible by a caught signal.
    ///
    /// Backend: enroll a zone record on the lock's release
    /// ([`crate::kernel::continuation::ipc_lock::RetainedIpcLockOperation::defer`]),
    /// release the execution lease, and resume this operation through
    /// [`super::SyscallDispatcher::resume_ipc_lock_operation`] when the record
    /// is handed back. Terminal cancellation drops it, rolling it back.
    IpcLockContended(
        #[serde(skip_serializing)]
        Box<crate::kernel::continuation::ipc_lock::RetainedIpcLockOperation>,
    ),
    /// Backend: write `value` into the guest's syscall return register, service any
    /// signal that became pending during the call, and resume the task.
    Returned { value: i64 },
    /// `sched_yield(2)` reached the threaded runtime. A bounded M:N backend
    /// must release its current vCPU lease before yielding so a runnable guest
    /// thread queued behind the budget can make progress; yielding only the
    /// host pthread retains the scarce lease and can deadlock oversubscribed
    /// thread groups. Unbounded backends reduce this to the historical host
    /// `yield_now` fast path.
    ///
    /// Backend: complete the syscall with 0, service pending signals (a thread
    /// looping on `sched_yield` must still take them), then RELEASE the guest
    /// execution lease before yielding.
    SchedulerYield,
    /// Backend: complete the syscall with `errno.guest_retval()` (the negative
    /// errno), service pending signals, and resume the task.
    Errno { errno: LinuxErrno },
    /// An admitted EL1 owner declined memory preparation before the host
    /// source was consumed. The runtime enrolls this exact owner/cause/revision
    /// in the zone, releases the executor, and retries the saved syscall only
    /// after its producer publishes a wake.
    /// Cancellation won before an owner effect acquired commit custody.
    OwnerCancelled(#[serde(skip_serializing)] crate::kernel::continuation::OwnerWaitCancellation),
    OwnerMemoryWait {
        #[serde(skip_serializing)]
        wait: carrick_el1_abi::PortalOwnerWait,
        /// Bytes already committed and consumed in this dispatch attempt.
        committed: u64,
    },
    /// Physical supply was not yet published. No source byte was consumed;
    /// retry the same saved syscall after serving this exact owner receipt.
    OwnerMemorySupply {
        #[serde(skip_serializing)]
        request: carrick_guest_mem::MemorySupplyRequest,
        committed: u64,
    },
    /// A retained physical writer must drain before an owner permit can be
    /// issued. The executor parks on the exact retained dependency.
    OwnerPhysicalWait {
        #[serde(skip_serializing)]
        wait: carrick_guest_mem::OwnedMemoryWait,
        committed: u64,
    },
    /// Backend: retire the syscall and take this Linux PROCESS through its terminal
    /// with `code`; nothing is written back.
    Exit { code: i32 },
    /// Backend: retire the syscall, record the fatal signal for the crash report,
    /// and terminate this Linux process with status `128 + signum`.
    SignalDeath { signum: i32 },
    /// `clone(2)` with process-creation flags. The backend materializes a new
    /// Linux task on the kernel's prepared fork — it creates no host process —
    /// and writes the child pid (parent) or 0 (child) into x0 to complete the
    /// syscall.
    ///
    /// `pidfd_out` is `Some(addr)` when `CLONE_PIDFD` was requested: the
    /// runtime allocates a pidfd for the new child and writes its (32-bit) fd
    /// to `addr` in the parent. Go's `os/exec` clones with `CLONE_PIDFD` and
    /// then waits on that fd.
    ///
    /// Backend: publish the prepared fork through
    /// `kernel::operations::PreparedFork::commit`, then start executing the child
    /// task at the caller's frame with return value 0 (on `child_stack` when
    /// nonzero) while the caller's syscall completes with the child's visible pid;
    /// a `vfork` request instead suspends the caller until the child execs or
    /// exits. See `carrick-kernel-example/src/scripted.rs::on_fork`.
    Fork {
        /// Complete clone flag set used to derive the authoritative kernel plan.
        flags: u64,
        pidfd_out: Option<u64>,
        /// `CLONE_PARENT`: the child is guest-parented to the caller's parent,
        /// even though Carrick must still create it as a host child of the
        /// caller. Runtime fork code records that guest parent in fork-coherent
        /// shared state.
        clone_parent: bool,
        /// `CLONE_PARENT_SETTID`: write the child's guest-visible pid/tid to
        /// this `pid_t *` before returning to the caller. Linux makes the store
        /// visible in the child as well for CLONE_VM; Carrick's process fork is
        /// CoW, so runtime fork code mirrors the write into both branches.
        parent_tid_addr: Option<u64>,
        /// `CLONE_CHILD_SETTID`: write the child's guest-visible pid/tid to
        /// this child-memory `pid_t *` before the child returns from clone.
        child_tid_addr: Option<u64>,
        /// Guest-requested exit signal (low byte of clone flags / clone3
        /// `exit_signal`). Delivered to the parent on child exit instead of a
        /// hardcoded SIGCHLD. `0` means "no exit signal" (e.g. `clone(0)`).
        exit_signal: u32,
        /// The clone's stack argument for an ORDINARY (non-vfork) fork-like
        /// clone: `0` (fork/clone(SIGCHLD, NULL) — the common case) keeps the
        /// parent's SP; a nonzero value runs the CHILD on that stack, exactly
        /// as the kernel does — glibc/musl's `__clone` stub then pops the
        /// child function off the NEW stack (LTP clone01 et al. crashed
        /// without this, the child resuming on the parent's frames).
        child_stack: u64,
        /// `CLONE_VFORK` (+`CLONE_VM`): the vfork-for-exec shape (Go `os/exec`,
        /// glibc `posix_spawn`). `Some(child_stack)` requests the vfork path — the
        /// runtime forks a child that SHARES the parent's guest RAM (not a CoW
        /// snapshot) and SUSPENDS the parent vCPU until the child `execve`s or
        /// `_exit`s. `child_stack` is the clone's stack argument: `0` (NULL, which
        /// Go uses) keeps the parent's SP, a nonzero value runs the child on that
        /// stack. `None` is an ordinary CoW fork.
        vfork: Option<u64>,
    },
    /// `execve(2)` succeeded so far in the dispatcher (path readable,
    /// argv/envp resolved). The runtime must:
    ///   1. Tear down the current guest address space.
    ///   2. Load the new ELF (handling the interpreter chain).
    ///   3. Rebuild the trap engine's mappings and vCPU state.
    ///
    /// Because `execve` does not return on success, the syscall has
    /// no retval to write into x0 — the runtime simply resumes the
    /// loop with the new entry point.
    ///
    /// Backend: drain the sibling threads, then perform the three steps above and
    /// resume at the new entry point without completing a syscall return.
    Execve {
        path: String,
        // argv/env are opaque BYTE strings (Linux ABI), not UTF-8 — a guest may
        // legitimately pass non-UTF-8 args/env (e.g. CPython regrtest's
        // PYTHONREGRTEST_UNICODE_GUARD). The executable `path` stays a String
        // (resolved against the String/Path fs layer).
        argv: Vec<Vec<u8>>,
        env: Vec<Vec<u8>>,
    },
    /// Guest requested a change to the vCPU memory-ordering model via
    /// `prctl(PR_SET_MEM_MODEL, …)`. Apple Rosetta 2 issues this at startup to
    /// turn on hardware x86_64 TSO ordering. The dispatcher has no access to the
    /// vCPU, so the runtime loop performs the `ACTLR_EL1.EnTSO` write on the
    /// active vCPU thread and then completes the syscall with 0.
    ///
    /// Backend: apply the memory-ordering model on the active vCPU, then complete
    /// the syscall with 0.
    SetMemoryModel { tso: bool },
    /// Back a dynamic high-VA `mmap` (a guest VA at/above 1 TiB that can't be
    /// identity-mapped — HVF's IPA is 40 bits). Apple Rosetta reserves its
    /// translation working set at ~240 TiB. The runtime `hv_vm_map`s anonymous
    /// memory at `ipa`, builds a VA→IPA stage-1 path for `[va, va+len)`, and
    /// completes the `mmap` with `va`. The dispatcher has already reserved `ipa`
    /// from the low alias arena (`crate::memory::LINUX_ALIAS_IPA_BASE`).
    ///
    /// Backend: claim `transaction` under a host-alias permit, map `backing` at
    /// `ipa` for `[va, va+len)` with `payload` at offset 0, publish the frame
    /// inventory, make the range guest-inaccessible when `prot_none`, commit the
    /// claimed install, and complete with `success_retval` — on any failure abandon
    /// the transaction and lower to a guest errno, never abort the carrier.
    MapHostAlias {
        /// Opaque pending metadata commit. Every runtime consumer must claim it
        /// immediately before host mapping, then commit exactly once on full
        /// success or abort on any map/protection failure.
        transaction: HostAliasTransaction,
        va: GuestVa,
        ipa: Gpa,
        len: u64,
        /// Value the syscall returns on success. `mmap` answers with the
        /// mapped address; `mprotect`, which installs an alias lazily when it
        /// commits a reservation that never had backing, must answer 0 — a
        /// nonzero return there reads as failure to every libc wrapper.
        success_retval: i64,
        /// Bytes to copy into the freshly-mapped region at offset 0 (the file
        /// content for a snapshot mmap; empty for anonymous, which the host
        /// anon mapping already zeroes). Ignored for a file backing — a live
        /// file mapping is backed by the page cache directly.
        payload: Vec<u8>,
        /// What backs the host memory at `ipa`: an anonymous mapping (private
        /// or fork-coherent), or a file mapping — `MAP_SHARED` (guest writes
        /// reach the page cache, coherent with other openers) or `MAP_PRIVATE`
        /// (clean pages keep tracking later writes to the file, dirtied pages
        /// detach, exactly Linux's per-page COW). A shared file's `host_prot`
        /// MUST match the fd's access mode (a `PROT_WRITE` MAP_SHARED of a
        /// read-only fd is EACCES). The fd is a dup the backend owns and closes
        /// after mapping.
        backing: HostAliasBacking,
        /// Complete Linux `PROT_*` mask. Identity-native backends need all
        /// R/W/X bits to enforce guest accesses and translation eligibility;
        /// VMM backends may continue using `prot_none` for their leaf fast path.
        prot: u64,
        /// The guest asked for `PROT_NONE`: after installing the alias mapping
        /// the runtime must make the range guest-INACCESSIBLE (invalidate the
        /// fresh leaves), so the guest's own access faults (SIGSEGV/ACCERR)
        /// instead of reaching the host backing — which for a PROT_NONE
        /// `MAP_SHARED` file is itself mapped `PROT_NONE`, and a guest touch
        /// through a present leaf crashes the vCPU (KVM_RUN EFAULT / stage-2
        /// abort: LTP mmap05's TBROK).
        prot_none: bool,
    },
    /// Guest invoked `rt_sigreturn(2)` (syscall 139). The runtime must
    /// pop the Carrick sigframe at SP_EL0, restore the saved register
    /// state, and resume — without advancing PC the way a normal SVC
    /// completion would. There is no retval to write into x0; the
    /// restored x0 IS the return value.
    ///
    /// Backend: restore the saved registers and signal mask from the sigframe and
    /// resume at the restored PC WITHOUT completing a syscall return; a bad frame
    /// is `force_sigsegv` on this process, never a carrier abort.
    SigReturn,
    /// Thread-creating `clone(2)`/`clone3(2)` (CLONE_VM|CLONE_THREAD|...).
    /// The runtime spawns a new host thread + vCPU sharing this process's VM.
    ///
    /// Backend: start a new logical guest thread on this mm at `stack`/`tls` with
    /// the requested tid stores, completing the caller with the child's visible
    /// tid — or with `EAGAIN` when admission refuses the thread.
    CloneThread {
        stack: u64,       // child SP (clone arg)
        tls: Option<u64>, // CLONE_SETTLS value -> TPIDR_EL0
        flags: u64,
        parent_tid_addr: u64,      // CLONE_PARENT_SETTID target (0 = none)
        child_tid_addr: u64,       // CLONE_CHILD_SETTID target (0 = none)
        clear_child_tid_addr: u64, // CLONE_CHILD_CLEARTID target (0 = none)
    },
    /// A single thread exited via `exit(2)` (NOT exit_group): the runtime
    /// performs the CLONE_CHILD_CLEARTID futex wake and ends just this host
    /// thread. If it was the last live thread the process exits.
    ///
    /// Backend: perform the `CLONE_CHILD_CLEARTID` zero-store and futex wake,
    /// retire this thread from the kernel graph (`CarrierProcess::exit_thread`),
    /// stop executing it, and take the process terminal if it was the last live
    /// thread.
    ThreadExit { code: i32 },
    /// Guest `tgkill`/`tkill` targeting a *sibling* thread (not self). The
    /// handler can't reach the target's vCPU, so the runtime publishes the
    /// signal for `tid` and forces that vCPU out of the guest (vcpu_kick) so it
    /// delivers promptly. Completes the calling syscall with 0, or -ESRCH if
    /// the target raced to exit. Only emitted on the multi-threaded path.
    ///
    /// Backend: publish `signum` for the target thread and force it out of the
    /// guest so it delivers promptly, completing the caller with 0, or `-ESRCH` if
    /// the target raced to exit.
    SignalThread {
        tid: crate::thread::ThreadId,
        signum: i32,
        #[serde(skip)]
        kernel_target: Option<crate::kernel::ThreadKey>,
    },
    /// `FUTEX_WAIT` whose value-check passed under the dispatcher lock: the
    /// guest word equals the expected value, so this thread must block.
    /// The handler CANNOT block while holding the dispatcher lock (a sibling's
    /// `FUTEX_WAKE` would deadlock), so it returns this outcome and the
    /// runtime drops the lock, parks on the prepared futex token, then completes the
    /// syscall with 0 (woken) or -ETIMEDOUT (timed out).
    ///
    /// Backend: suspend the task (see the blocking-outcome contract on
    /// [`DispatchOutcome`]); the private futex wake or the timeout completes it.
    FutexWait {
        wait: crate::thread::FutexWait,
        timeout: Option<Duration>,
    },
    /// Backend: as [`DispatchOutcome::FutexWait`], and complete a woken wait with
    /// `index` (the waitv slot that fired).
    FutexWaitv {
        wait: crate::thread::FutexWait,
        timeout: Option<Duration>,
        index: i64,
    },
    /// A private `FUTEX_WAIT`/`FUTEX_WAIT_BITSET` (or the waited entry of a
    /// `futex_waitv`) of a process whose private futexes the in-guest zone
    /// serves ([`crate::el1_zone`]). The runtime parks the thread in the zone
    /// queue for `(zone mm, uaddr)` after re-checking the word under the
    /// bucket lock (`EAGAIN` if it changed), so a waker in either venue finds
    /// it; a wake completes it with `index`.
    ///
    /// Backend: park in the zone (capturing the thread's EL0 context) and
    /// suspend on its zone continuation; complete with `index` when woken,
    /// `-ETIMEDOUT` at `timeout`, `-EINTR` for a signal.
    ZoneFutexWait {
        /// The waiting address space's one queue, resolved by the
        /// dispatcher from its mm: the backend parks there and nowhere else.
        #[serde(skip)]
        queue: crate::el1_zone::ZoneFutexQueue,
        #[serde(serialize_with = "serialize_futex_address")]
        uaddr: carrick_personality_linux::sched::MmFutexKey,
        value: u32,
        bitset: u32,
        timeout: Option<Duration>,
        index: u32,
    },
    /// A host wake (or requeue) on a zone process's private futex woke
    /// `value` waiters; `woken` are those it made host-owned (the others it
    /// queued in the guest).
    ///
    /// Backend: hand every record in `woken` back to its thread, then
    /// complete with `value`.
    ZoneFutexWoken {
        value: i64,
        #[serde(skip)]
        woken: Vec<carrick_el1_abi::RecordRef>,
    },
    /// A `FUTEX_WAIT` on a genuine `MAP_SHARED` file mapping — an inter-PROCESS
    /// rendezvous (LTP `tst_checkpoint`). The in-process parking-lot table can't
    /// reach a waker in another carrick process, so the runtime blocks on the
    /// host `__ulock` keyed by the SHARED physical page (`host_addr` is the host
    /// VA of the futex word). Like `FutexWait` it must not block under the
    /// dispatcher lock; the runtime waits interruptibly and completes the
    /// syscall. `value` is the expected futex word (the kernel re-compares).
    ///
    /// Backend: suspend the task; the wait must ride the cross-process
    /// `PlatformFutex` seam on the shared page so it pairs with a
    /// [`DispatchOutcome::SharedFutexWake`] from another carrick process.
    SharedFutexWait {
        target: SharedFutexTarget,
        generation: crate::thread::FutexWait,
        value: u32,
        timeout: Option<Duration>,
    },
    /// Backend: as [`DispatchOutcome::SharedFutexWait`], completing a woken wait
    /// with `index`.
    SharedFutexWaitv {
        target: SharedFutexTarget,
        generation: crate::thread::FutexWait,
        value: u32,
        timeout: Option<Duration>,
        index: i64,
    },
    /// A `FUTEX_WAKE` on a genuine `MAP_SHARED` mapping — the cross-PROCESS wake
    /// counterpart of [`DispatchOutcome::SharedFutexWait`]. The wake must reach a
    /// waiter parked in ANOTHER carrick process on the same physical page, so it
    /// is routed through the `PlatformFutex::shared_wake` seam (HVF → `__ulock`
    /// one-at-a-time with `sched_yield`; KVM → host `SYS_futex(FUTEX_WAKE)`).
    /// The handler returns this outcome (instead of calling the backend wake
    /// inline) so the loop reaches the same `PlatformFutex` the `SharedFutexWait`
    /// side uses, keeping the wait/wake pair on ONE seam. `count` is the guest's
    /// requested wake count (`FUTEX_WAKE`'s `val`); the loop completes the syscall
    /// with the number actually woken.
    ///
    /// Backend: wake up to `count` waiters on the shared page through the
    /// `PlatformFutex` seam and complete with the number actually woken.
    SharedFutexWake {
        target: SharedFutexTarget,
        count: u32,
    },
    /// Backend: wake `wake` and requeue `requeue` waiters from `from` to `to` on
    /// that same seam, completing with woken + requeued.
    SharedFutexRequeue {
        from: SharedFutexTarget,
        to: SharedFutexTarget,
        wake: u32,
        requeue: u32,
    },
    /// Wait until an internal fork-shared word changes, then re-dispatch the
    /// original syscall. This is for runtime-owned kernel objects such as SysV
    /// message queues: the wait condition is not the syscall result, it only says
    /// the object state might have changed. The loop must release dispatcher and
    /// vCPU resources while parked, then retry the handler under fresh state.
    ///
    /// Backend: suspend the task until the word changes, then RE-DISPATCH the
    /// original syscall; the word says only that the object state may have changed.
    WaitOnSharedWord {
        location: SharedFutexLocation,
        waiter_key: usize,
        generation: crate::thread::FutexWait,
        value: u32,
        /// Owned SysV message-queue wait authority. This keeps the exact
        /// wait-word mmap/fd and blocked queue id alive across executor
        /// suspension; `None` is reserved for non-SysV runtime-owned words.
        #[serde(skip_serializing)]
        sysv: Option<SysvWaitState>,
    },
    /// A blocking-mode I/O syscall (ppoll/pselect/poll/select with no fd ready,
    /// or — later — recvfrom/accept/read that would block) needs to wait for
    /// host-fd readiness. Like `FutexWait`, the handler MUST NOT block while
    /// holding the dispatcher lock — that starves every sibling thread (CPython's
    /// GIL handoff, a server's worker threads, see the "dispatcher lock"). It
    /// returns this outcome; the runtime drops the lock, `libc::poll`s the host
    /// fds (signal-interruptible) up to `timeout`, then either completes the
    /// syscall (timeout → 0, signal → EINTR) or re-dispatches it (a fd became
    /// ready → the handler now finds it and returns the revents). The handler
    /// has already written zeroed revents into guest memory, so a timeout
    /// completion needs no further writes.
    ///
    /// Backend: suspend the task on the exact fd descriptions in `fds` under
    /// `sig_mask` and complete per `completion`; do not poll host fds from the
    /// syscall handler's worker.
    WaitOnFds {
        /// (host_fd, poll events) pairs to wait on.
        fds: WaitFds,
        /// `None` = wait forever (signal-interruptible).
        timeout: Option<Duration>,
        /// The wait's signal-masking policy. `Replace(set)` carries a POSIX
        /// sigmask that REPLACES the thread's persistent mask for the wait
        /// (`ppoll`/`pselect6`/`epoll_pwait`): a signal blocked by the set does
        /// NOT interrupt the wait (it stays pending and is delivered after the
        /// syscall), and a signal the set UNBLOCKS must interrupt even if
        /// persistently blocked — the interrupt predicate uses the set ALONE.
        /// `Additive(set)` (the default for plain `read`/`recv`/`connect`,
        /// usually with an empty set) means the effective wait mask is the
        /// thread's persistent mask plus the set. (probe `ppollunblock` vs
        /// `maskfork`.)
        sig_mask: WaitSigMask,
        /// Completion behavior distinguishing fd, poll, and select wait semantics.
        completion: FdWaitCompletion,
    },
    /// A blocking `write(2)` to a host FIFO made partial progress and then hit
    /// host EAGAIN. Re-dispatching the original syscall would duplicate the
    /// written prefix, while parking inside the dispatcher would starve sibling
    /// threads that may close the read end or deliver the interrupting signal.
    /// The runtime owns this staged continuation, waits for POLLOUT with the
    /// dispatcher lock released, and completes with the Linux-visible result.
    ///
    /// Backend: suspend the task holding this staged write's exact endpoint and
    /// completed byte offset; never restart the write from offset 0 and never
    /// invent a short write.
    BlockingWrite(BlockingWrite),
    /// A timerfd read waiting on a Carrick-owned timer.  Unlike a generic fd
    /// wait, this owns the exact description and must complete that operation
    /// even if its numeric fd was subsequently reused.
    ///
    /// Backend: suspend the task holding this exact description, so a reused
    /// numeric fd cannot retarget the completion.
    BlockingTimerFdRead(#[serde(skip)] crate::dispatch::format_time::BlockingTimerFdRead),
    /// A parsed SysV semaphore operation parked outside the dispatcher.  It
    /// retains the exact semaphore-set generation and operation array, so an
    /// `IPC_RMID`/id-reuse race cannot retarget completion.
    ///
    /// Backend: suspend the task holding this exact set generation and operation
    /// array.
    BlockingSemop(#[serde(skip)] crate::dispatch::sysv::BlockingSemop),
    /// A POSIX message-queue send or receive parked outside the dispatcher.
    /// It retains the exact queue and captured operation across fd close/reuse.
    ///
    /// Backend: suspend the task holding this exact queue and captured operation.
    BlockingMqueue(#[serde(skip)] crate::dispatch::mqueue::BlockingMqueue),
    /// Retained poll/select operation.  Its completion samples the admission
    /// snapshot and either writes final output or re-parks itself.
    ///
    /// Backend: suspend the task holding this retained operation; its completion
    /// either writes the final output or re-parks itself.
    BlockingFdWait {
        #[serde(skip)]
        wait: crate::dispatch::fd_wait::BlockingFdWait,
        sig_mask: WaitSigMask,
    },
    /// A pending FIFO open waiting for peer arrival. It retains the reserved
    /// descriptor slot, path, access mode, and presence registration token,
    /// so the descriptor is not visible/reused while waiting and is committed
    /// directly upon completion without re-dispatching from guest memory.
    BlockingOpen(#[serde(skip)] crate::dispatch::retained_open::BlockingOpen),
    /// A pending record-lock or flock operation. The dispatcher retains its
    /// parsed request and exact ownership; the continuation reactor attempts
    /// acquisition without occupying a guest executor while a conflict remains.
    ///
    /// Backend: suspend the task holding this retained request; the continuation
    /// reactor retries acquisition without occupying a guest executor.
    BlockingRecordLock(BlockingRecordLock),
    /// An in-process HvPatch child is still running. There is no Darwin child
    /// fd/kqueue event to wait on, so the threaded loop performs a short,
    /// signal/fork-interruptible park and re-dispatches the original wait.
    ///
    /// Backend: suspend on the child selector enrolled against THIS `precheck`
    /// generation, then re-dispatch the wait; there is no host child to wait on.
    WaitOnHvpatchChild {
        /// Exact guest PID for `wait4(pid)` / `waitid(P_PID, pid)`, or `None`
        /// for an any-child selector. This is guest-domain process identity;
        /// no Darwin child process exists for HvPatch.
        target: Option<i32>,
        sig_mask: WaitSigMask,
        /// The parent's wake generation as of the scan that found nothing to
        /// reap. The continuation must enroll against THIS, not against a
        /// generation re-read when it is captured: a child that exits in
        /// between publishes its edge before the capture, and a capture-time
        /// reading then subscribes past it and parks forever.
        precheck: crate::kernel::ChildWaitPrecheck,
    },
    /// A ptrace request found its tracee's ptrace-stop published — and
    /// possibly already reported to the tracer by `wait(2)` — but the tracee
    /// has not yet settled into it. ptrace(2) guarantees a tracee observed in
    /// ptrace-stop stays stopped and that requests operate on it, so the
    /// request must not fail with `ESRCH` in that window: it waits for the
    /// tracee's own settlement edge, then re-dispatches and re-evaluates
    /// (Linux semantics again, including `ESRCH` if the tracee died or the
    /// stop was cancelled meanwhile). Nothing was performed before parking,
    /// so the re-dispatch is the whole request.
    ///
    /// Backend: suspend on the tracer's task wake enrolled against THIS
    /// `precheck` generation, then re-dispatch the ptrace request. The wait
    /// is killable only (like a vfork parent): other signals stay pending
    /// until the request completes.
    WaitOnPtraceStopSettle {
        #[serde(skip)]
        tracee: crate::kernel::TaskKey,
        precheck: crate::kernel::objects::PtraceSettlePrecheck,
    },
    /// A synchronous signal wait found no matching signal already pending and
    /// must wait until one of `wait_set` arrives, or until `timeout` elapses.
    /// `rt_sigtimedwait` uses its caller-supplied timeout; `rt_sigsuspend` uses
    /// `None` after installing its temporary mask and saved-mask restoration.
    /// The runtime
    /// parks without holding dispatcher locks, wakes for matching signals
    /// (re-dispatching the same syscall so the dispatcher can dequeue the
    /// signal and write `siginfo_t` through the original guest pointer) — OR
    /// for an unblocked signal OUTSIDE `wait_set`, which must interrupt the
    /// wait with EINTR after its handler is delivered (sigtimedwait is never
    /// restarted, even under SA_RESTART — signal(7)).
    ///
    /// Backend: suspend until a `wait_set` signal arrives (re-dispatching so the
    /// kernel dequeues it and writes `siginfo_t`), `timeout` elapses, or an
    /// unblocked signal outside the set interrupts the wait with EINTR.
    WaitOnSignals {
        wait_set: SigSet,
        /// Signals that must NOT wake the park
        /// ([`carrick_abi::SigBlockMask::for_signal_wait`], precomputed at
        /// dispatch). The distinct TYPE exists because passing `!wait_set`
        /// here was the empty-set hang: `rt_sigtimedwait(set=∅, NULL)`
        /// blocked every signal, so the unblocked caught signal that must
        /// EINTR the wait (LTP sigtimedwait01 et al.) could never wake the
        /// waiter.
        block_mask: SigBlockMask,
        timeout: Option<Duration>,
    },
    /// A relative sleep (`nanosleep`/`clock_nanosleep`). The run loop performs
    /// the timed wait via the per-thread waiter — NOT a blocking host nanosleep
    /// inside the dispatcher — so the sleep is interruptible by a guest signal
    /// (EINTR) AND, critically, can PARK for a fork-quiesce: a sibling stuck in
    /// a synchronous host nanosleep never reaches the run-loop top, so a
    /// multithreaded fork would otherwise deadlock waiting for it to quiesce.
    /// The run loop preserves the deadline across re-dispatch (quiesce-park),
    /// so the sleep is not restarted. `duration` is the (relative) remaining
    /// time; an ABSTIME clock_nanosleep is pre-converted by the handler.
    ///
    /// Backend: suspend for `duration` through the task's waiter — never a host
    /// `nanosleep` in the handler — preserving the deadline across re-dispatch so
    /// the sleep is not restarted.
    WaitOnSleep {
        duration: Duration,
        remaining: Option<GuestPtr>,
    },
}

impl DispatchOutcome {
    /// Construct an errno outcome. The guest receives `-errno`.
    #[inline]
    pub fn errno(errno: LinuxErrno) -> Self {
        DispatchOutcome::Errno { errno }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinearMemory {
    pub(in crate::dispatch) base: u64,
    pub(in crate::dispatch) bytes: Vec<u8>,
}

impl LinearMemory {
    pub fn new(base: u64, bytes: Vec<u8>) -> Self {
        Self { base, bytes }
    }
}

impl GuestMemory for LinearMemory {
    fn atomic_load_user_u32(&self, address: u64) -> Result<u32, MemoryError> {
        let offset = address
            .checked_sub(self.base)
            .and_then(|offset| usize::try_from(offset).ok())
            .filter(|offset| address.is_multiple_of(4) && *offset + 4 <= self.bytes.len())
            .ok_or(MemoryError::OutOfBounds { address, length: 4 })?;
        let mut bytes = [0; 4];
        bytes.copy_from_slice(&self.bytes[offset..offset + 4]);
        Ok(u32::from_ne_bytes(bytes))
    }

    fn atomic_compare_exchange_user_u32(
        &mut self,
        address: u64,
        expected: u32,
        desired: u32,
    ) -> Result<u32, MemoryError> {
        let observed = self.atomic_load_user_u32(address)?;
        if observed == expected {
            let offset = (address - self.base) as usize;
            self.bytes[offset..offset + 4].copy_from_slice(&desired.to_ne_bytes());
        }
        Ok(observed)
    }

    /// Writable means inside the linear backing: it models no protections,
    /// but nothing outside it is mapped at all.
    fn guest_range_is_writable(&self, address: u64, length: usize) -> bool {
        address
            .checked_sub(self.base)
            .and_then(|offset| usize::try_from(offset).ok())
            .and_then(|offset| offset.checked_add(length))
            .is_some_and(|end| end <= self.bytes.len())
    }

    fn read_bytes_raw(&self, address: u64, length: usize) -> Result<Vec<u8>, MemoryError> {
        let offset = address
            .checked_sub(self.base)
            .ok_or(MemoryError::OutOfBounds { address, length })?;
        let offset =
            usize::try_from(offset).map_err(|_| MemoryError::OutOfBounds { address, length })?;
        let end = offset
            .checked_add(length)
            .ok_or(MemoryError::OutOfBounds { address, length })?;
        if end > self.bytes.len() {
            return Err(MemoryError::OutOfBounds { address, length });
        }
        Ok(self.bytes[offset..end].to_vec())
    }

    fn write_bytes_raw(&mut self, address: u64, bytes: &[u8]) -> Result<(), MemoryError> {
        let offset = address
            .checked_sub(self.base)
            .ok_or(MemoryError::OutOfBounds {
                address,
                length: bytes.len(),
            })?;
        let offset = usize::try_from(offset).map_err(|_| MemoryError::OutOfBounds {
            address,
            length: bytes.len(),
        })?;
        let end = offset
            .checked_add(bytes.len())
            .ok_or(MemoryError::OutOfBounds {
                address,
                length: bytes.len(),
            })?;
        if end > self.bytes.len() {
            return Err(MemoryError::OutOfBounds {
                address,
                length: bytes.len(),
            });
        }
        self.bytes[offset..end].copy_from_slice(bytes);
        Ok(())
    }

    fn host_read(&self, address: u64, len: usize) -> Option<carrick_guest_mem::HostRead> {
        let offset = address.checked_sub(self.base)?;
        let offset = usize::try_from(offset).ok()?;
        let end = offset.checked_add(len)?;
        if end <= self.bytes.len() {
            // SAFETY: the linear backing lives as long as this memory and is
            // never unmapped or recycled; the caller holds `&self` only for the
            // lookup, but no host call outlives the dispatch that owns it.
            Some(unsafe {
                carrick_guest_mem::HostRead::retained(
                    carrick_guest_mem::GuestVa::new(address),
                    self.bytes[offset..end].as_ptr(),
                    len,
                    None,
                )
            })
        } else {
            None
        }
    }

    fn host_ptr_for_write(&mut self, address: u64, len: usize) -> Option<*mut u8> {
        let offset = address.checked_sub(self.base)?;
        let offset = usize::try_from(offset).ok()?;
        let end = offset.checked_add(len)?;
        if end <= self.bytes.len() {
            Some(self.bytes[offset..end].as_mut_ptr())
        } else {
            None
        }
    }
}

impl CurrentMmMemory for LinearMemory {}

/// Why an admitted MM's private root node range lost its frames.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnerRetirement {
    /// `MADV_DONTNEED` returned the pages to the node's retained source.
    FileDiscard,
    /// `MADV_DONTNEED` of a private anonymous node: its next touch is a
    /// fresh zero page from the owner.
    AnonymousDiscard,
    /// In-place `mremap` growth cleared predecessor backing under the
    /// extension before the node's source supplies it.
    FileGrowth,
}

impl std::fmt::Display for OwnerRetirement {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::FileDiscard => "private file discard",
            Self::AnonymousDiscard => "private anonymous discard",
            Self::FileGrowth => "private file mremap growth",
        })
    }
}

#[derive(Debug, ::thiserror::Error)]
#[allow(private_interfaces)]
pub enum DispatchError {
    #[error("continuation execution invariant failed: {0}")]
    CompletionInvariant(crate::kernel::continuation::CompletionFoldError),
    #[error("the launch kernel exported its Linux process authority")]
    SourceKernelAuthorityTransferred,
    #[error("owner memory preparation failed: {0}")]
    MemoryPreparation(String),
    #[error("file mmap attempted to reacquire its own owner gate: {0:?}")]
    MmapSelfHeldOwnerGate(carrick_el1_abi::PortalOwnerWait),
    /// Retiring a private root node's frames (a discard, or the predecessor
    /// backing under an in-place file growth) failed after its translation
    /// edit began: the old owner can be neither trusted nor restored, so the
    /// run must stop rather than answer the guest.
    #[error("{operation} retirement is indeterminate at {address:#x}+{len:#x}: {error}")]
    OwnerRetirementIndeterminate {
        operation: OwnerRetirement,
        address: u64,
        len: u64,
        error: carrick_guest_mem::MemoryError,
    },
    /// A dispatch that handed its stdio sink write to the carrier settled
    /// as something other than that write's full length (#4034).
    #[error("deferred stdio write of {len} bytes settled as {settled}")]
    DeferredStdioSettled { len: usize, settled: String },
    #[error("host wait requires the exact outer resource scope")]
    HostWaitResourceScope,
    #[error("host wait completed after its exact thread retired")]
    HostWaitRetired,
    #[error("host wait authority rejected: {0}")]
    HostWaitAuthority(crate::kernel::SchedulerError),
    #[error("guest memory read length does not fit this host: {0}")]
    LengthTooLarge(u64),
    #[error("syscall interceptor panicked in container {container_id:?}")]
    InterceptorPanicked {
        container_id: crate::kernel::ContainerId,
    },
    /// A guest-visible errno. Unlike [`DispatchError::LengthTooLarge`] (which is
    /// a fatal, unrepresentable condition that aborts the run), this is lowered
    /// to a [`DispatchOutcome::Errno`] at the dispatch boundary
    /// ([`lower_handler_result`]). It lets a handler `?`-propagate an errno —
    /// `let x = helper()?;` instead of `match helper() { Err(e) => return
    /// Ok(e.into()), Ok(v) => v }` — collapsing the pervasive errno-forwarding
    /// boilerplate. The guest observes exactly the same `-errno` either way.
    #[error("guest-visible errno: {}", .0.get())]
    Errno(LinuxErrno),
    #[error("fatal file authority error: {0:?}")]
    FileAuthorityFatal(crate::file_authority::AuthorityFatal),
    /// The shared EL1 reservation root that owns this MM's delegated anonymous
    /// facts refused a host-venue step that its ownership invariant requires
    /// to succeed (exact MM, admitted root, host queue held). Fatal: no host
    /// copy exists to answer from instead.
    #[error("reservation root refused a host-venue step: {0:?}")]
    ReservationAuthority(carrick_el1::memory::reservations::Refusal),
    #[error("reservation root busy: {0:?}")]
    ReservationBusy(super::mem::ReservationBusy),
    /// A read-only memory-owner observation met a live holder: lowered to
    /// [`DispatchOutcome::OwnerMemoryWait`] at the dispatch boundary
    /// ([`lower_handler_result`]), so the syscall parks and reruns.
    #[error("memory owner observation busy: {0:?}")]
    ObservationBusy(super::mem::ObservationBusy),
    #[error("MM executor admission failed: {0}")]
    MmExecutorAdmission(crate::kernel::MmOccupancyError),
    #[error("MM mutation requires a page-table pause while a peer executor is active")]
    MmMutationPeerExecutor,
    #[error("caller-MM executor release requires an active executor participation")]
    MmExecutorParticipationUnavailable,
    #[error("caller-MM executor release requires an exact running execution lease")]
    MmExecutorExecutionLeaseUnavailable,
    #[error("caller-MM executor is bound to a different dispatch MM")]
    MmExecutorBindingDrift,
    #[error("caller-MM executor authority {executor:?} does not match kernel MM {kernel:?}")]
    MmExecutorKernelMmMismatch {
        executor: crate::kernel::MmId,
        kernel: crate::kernel::MmId,
    },
    #[error("caller-MM executor thread identity does not match the syscall context")]
    MmExecutorThreadIdentityMismatch,
    #[error("caller-MM execution lease is not the exact running lease: {0}")]
    MmExecutorExecutionLease(crate::kernel::objects::ThreadExecutionError),
    #[error("caller-MM execution lease names MM {lease:?}, expected {executor:?}")]
    MmExecutorExecutionMmMismatch {
        executor: crate::kernel::MmId,
        lease: crate::kernel::MmId,
    },
}

impl From<crate::file_authority::AuthorityFatal> for DispatchError {
    fn from(fatal: crate::file_authority::AuthorityFatal) -> Self {
        DispatchError::FileAuthorityFatal(fatal)
    }
}

impl From<super::mem::ObservationBusy> for DispatchError {
    fn from(busy: super::mem::ObservationBusy) -> Self {
        DispatchError::ObservationBusy(busy)
    }
}

impl From<LinuxErrno> for DispatchError {
    /// A typed Linux errno propagated via `?` becomes [`DispatchError::Errno`],
    /// lowered back to a guest errno outcome at the dispatch boundary.
    fn from(errno: LinuxErrno) -> Self {
        DispatchError::Errno(errno)
    }
}

impl From<MemoryError> for DispatchError {
    /// A guest-memory access fault is the guest handing us a bad pointer →
    /// `EFAULT`. Lets handlers `?`-propagate `memory.read_bytes(..)` /
    /// `write_bytes(..)` directly instead of the `match { Err(_) => return
    /// Ok(DispatchOutcome::errno(LINUX_EFAULT)) }` boilerplate (in handlers
    /// returning `Result<_, DispatchError>`; helpers returning
    /// `Result<_, LinuxErrno>` keep `.map_err(|_| LINUX_EFAULT)?`).
    fn from(_: MemoryError) -> Self {
        DispatchError::Errno(LINUX_EFAULT)
    }
}

/// Lower a syscall handler's result for the run loop. A
/// [`DispatchError::Errno`] is a guest-visible errno, so it becomes a normal
/// [`DispatchOutcome::Errno`]; every other `DispatchError` variant is a fatal
/// condition that stays `Err` and aborts the guest run. This is what lets
/// handlers `?`-propagate an errno while `LengthTooLarge` still aborts.
pub(crate) fn lower_handler_result(
    result: Result<DispatchOutcome, DispatchError>,
) -> Result<DispatchOutcome, DispatchError> {
    match result {
        Err(DispatchError::Errno(errno)) => Ok(DispatchOutcome::Errno { errno }),
        Err(DispatchError::ObservationBusy(busy)) => Ok(busy.into_owner_wait()),
        other => other,
    }
}

fn serialize_futex_address<S: serde::Serializer>(
    key: &carrick_personality_linux::sched::MmFutexKey,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_u64(key.guest_address().raw())
}

/// Sealed payload of a [`DispatchOutcome::ZoneFutexWait`]: the address space's
/// zone queue, guest/scheduler addresses, expected word, bitset, optional
/// timeout, and waitv index (#3948).
///
/// Fields are private and the type is non-`Copy` so carriers cannot forge a
/// foreign queue/address pair, mutate the expected word, or enqueue the same
/// wait twice outside `carrick-kernel::dispatch`.
///
/// ```compile_fail,E0451
/// use carrick_kernel::dispatch::ZoneFutexWait;
///
/// fn forge(wait: ZoneFutexWait) {
///     let _ = ZoneFutexWait {
///         queue: wait.queue(),
///         guest_address: wait.guest_address(),
///         scheduler_address: wait.scheduler_address(),
///         value: wait.value(),
///         bitset: wait.bitset(),
///         timeout: wait.timeout(),
///         index: wait.index(),
///     };
/// }
/// ```
///
/// ```compile_fail,E0616
/// use carrick_kernel::dispatch::ZoneFutexWait;
///
/// fn mutate(wait: &mut ZoneFutexWait) {
///     wait.value = 0;
/// }
/// ```
#[derive(Debug, PartialEq, Eq)]
#[must_use = "a zone futex wait must park in its address space's zone queue"]
pub struct ZoneFutexWait {
    queue: crate::el1_zone::ZoneFutexQueue,
    guest_address: carrick_core::personality::UserVa,
    scheduler_address: u64,
    value: u32,
    bitset: u32,
    timeout: Option<Duration>,
    index: u32,
}

impl ZoneFutexWait {
    /// The address space's zone futex queue resolved by the dispatcher.
    pub const fn queue(&self) -> crate::el1_zone::ZoneFutexQueue {
        self.queue
    }

    /// Guest virtual address of the futex word.
    pub const fn guest_address(&self) -> carrick_core::personality::UserVa {
        self.guest_address
    }

    /// Scheduler-domain bucket address paired with [`Self::guest_address`].
    pub const fn scheduler_address(&self) -> u64 {
        self.scheduler_address
    }

    /// Expected 32-bit futex word observed before parking.
    pub const fn value(&self) -> u32 {
        self.value
    }

    /// Futex bitset mask.
    pub const fn bitset(&self) -> u32 {
        self.bitset
    }

    /// Optional relative timeout carried by the futex wait.
    pub const fn timeout(&self) -> Option<Duration> {
        self.timeout
    }

    /// Waitv slot index (`0` for ordinary `FUTEX_WAIT`/`FUTEX_WAIT_BITSET`).
    pub const fn index(&self) -> u32 {
        self.index
    }
}

/// Sealed payload of a [`DispatchOutcome::ZoneFutexWoken`]: the guest wake
/// count and the zone waiter records that became host-owned (#3948).
///
/// Fields are private and the type is non-`Copy` so carriers cannot forge a
/// wake count or drop host handbacks without publishing them via
/// [`ZoneFutexWoken::publish_handbacks_and_return`].
///
/// ```compile_fail,E0451
/// use carrick_kernel::dispatch::ZoneFutexWoken;
///
/// let _ = ZoneFutexWoken {
///     value: 1,
///     woken: Vec::new(),
/// };
/// ```
///
/// ```compile_fail,E0616
/// use carrick_kernel::dispatch::ZoneFutexWoken;
///
/// fn mutate(woken: &mut ZoneFutexWoken) {
///     woken.value = 0;
/// }
/// ```
#[derive(Debug, PartialEq, Eq)]
#[must_use = "zone futex handbacks must be published before returning the wake count"]
pub struct ZoneFutexWoken {
    value: i64,
    woken: Vec<carrick_el1_abi::RecordRef>,
}

impl ZoneFutexWoken {
    /// Guest return value (number of woken/requeued waiters).
    pub const fn value(&self) -> i64 {
        self.value
    }

    /// Host-owned zone waiter records waiting to be handed back to their continuations.
    pub fn woken(&self) -> &[carrick_el1_abi::RecordRef] {
        &self.woken
    }

    /// Hand every host-owned woken waiter record back to its continuation and
    /// return the syscall's guest wake count.
    pub fn publish_handbacks_and_return(self) -> i64 {
        crate::el1_zone::hand_back(&self.woken);
        self.value
    }

    pub(crate) fn into_dispatch_outcome(self) -> DispatchOutcome {
        DispatchOutcome::ZoneFutexWoken {
            value: self.value,
            woken: self.woken,
        }
    }
}

/// Typed zone-futex dispatch action extracted from a [`DispatchOutcome`] (#3948).
#[derive(Debug, PartialEq, Eq)]
#[must_use = "a zone futex action must either park in the zone or publish handbacks before returning"]
pub enum ZoneFutexAction {
    /// Park the calling thread in its address space's zone futex queue.
    Wait(ZoneFutexWait),
    /// Publish host handbacks for woken zone waiters and complete with the wake count.
    Woken(ZoneFutexWoken),
}

impl DispatchOutcome {
    /// Extract a zone-futex action (`ZoneFutexWait` or `ZoneFutexWoken`) from
    /// this outcome, leaving every other outcome untouched in `Err(self)` (#3948).
    #[allow(clippy::result_large_err)]
    pub fn into_zone_futex_action(self) -> Result<ZoneFutexAction, Self> {
        match self {
            Self::ZoneFutexWait {
                queue,
                uaddr,
                value,
                bitset,
                timeout,
                index,
            } => Ok(ZoneFutexAction::Wait(ZoneFutexWait {
                queue,
                guest_address: uaddr.guest_address(),
                scheduler_address: uaddr.scheduler_address(),
                value,
                bitset,
                timeout,
                index,
            })),
            Self::ZoneFutexWoken { value, woken } => {
                Ok(ZoneFutexAction::Woken(ZoneFutexWoken { value, woken }))
            }
            other => Err(other),
        }
    }

    /// Extract a [`ZoneFutexWait`] from this outcome, leaving every other
    /// outcome (including `ZoneFutexWoken`) untouched in `Err(self)` (#3948).
    #[allow(clippy::result_large_err)]
    pub fn into_zone_futex_wait(self) -> Result<ZoneFutexWait, Self> {
        match self.into_zone_futex_action() {
            Ok(ZoneFutexAction::Wait(wait)) => Ok(wait),
            Ok(ZoneFutexAction::Woken(woken)) => Err(woken.into_dispatch_outcome()),
            Err(other) => Err(other),
        }
    }
}

/// Failure when resolving a parked vfork parent's continuation resume (#3948).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VforkParentResumeError {
    /// The vfork child PID was non-positive (`<= 0`).
    InvalidChildPid(i32),
    /// The vfork parent resumed with `None` or a non-release outcome
    /// (anything other than `Returned` or `ThreadExit`).
    MissingReleaseCompletion,
}

impl std::fmt::Display for VforkParentResumeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidChildPid(pid) => {
                write!(f, "vfork parent resume carried invalid child pid {pid}")
            }
            Self::MissingReleaseCompletion => {
                f.write_str("vfork parent resumed without release completion")
            }
        }
    }
}

impl std::error::Error for VforkParentResumeError {}

impl From<VforkParentResumeError> for crate::run_result::RuntimeError {
    fn from(error: VforkParentResumeError) -> Self {
        Self::Configuration(error.to_string())
    }
}

/// Sealed linear token authorizing a released vfork parent to restore its
/// identity page before completing `vfork()` with `child_pid` (#3948).
///
/// Only [`VforkParentResume::from_outcome`] constructs this token, and only
/// [`VforkParentReturn::stamp_identity_page`] converts it into a
/// [`StampedVforkParentReturn`] that can yield `DispatchOutcome::Returned`.
///
/// ```compile_fail,E0451
/// use carrick_kernel::dispatch::VforkParentReturn;
///
/// let _ = VforkParentReturn { child_pid: 42 };
/// ```
///
/// ```compile_fail,E0616
/// use carrick_kernel::dispatch::VforkParentReturn;
///
/// fn mutate(token: &mut VforkParentReturn) {
///     token.child_pid = 99;
/// }
/// ```
///
/// ```compile_fail,E0599
/// use carrick_kernel::dispatch::VforkParentReturn;
///
/// fn bypass_stamp(token: VforkParentReturn) {
///     let _ = token.into_return_outcome();
/// }
/// ```
#[derive(Debug, PartialEq, Eq)]
#[must_use = "vfork parent identity page must be restored via stamp_identity_page before completing vfork"]
pub struct VforkParentReturn {
    child_pid: i32,
}

impl VforkParentReturn {
    /// Positive child PID that will be returned to the parent once its
    /// identity page is restored.
    pub const fn child_pid(&self) -> i32 {
        self.child_pid
    }

    /// Restore the parent's identity page on `memory` and consume this token
    /// into a [`StampedVforkParentReturn`] only if stamping succeeds.
    pub fn stamp_identity_page<M: CurrentMmMemory>(
        self,
        memory: &mut M,
        dispatcher: &super::SyscallDispatcher,
        parent_context: &crate::kernel::KernelContext,
    ) -> Result<StampedVforkParentReturn, MemoryError> {
        crate::kernel::identity_page::stamp_identity_page(memory, dispatcher, parent_context)?;
        Ok(StampedVforkParentReturn {
            child_pid: self.child_pid,
        })
    }
}

/// Sealed linear proof that a released vfork parent's identity page has been
/// restored and `vfork()` may now complete with `child_pid` (#3948).
///
/// ```compile_fail,E0451
/// use carrick_kernel::dispatch::StampedVforkParentReturn;
///
/// let _ = StampedVforkParentReturn { child_pid: 42 };
/// ```
///
/// ```compile_fail,E0616
/// use carrick_kernel::dispatch::StampedVforkParentReturn;
///
/// fn mutate(stamped: &mut StampedVforkParentReturn) {
///     stamped.child_pid = 99;
/// }
/// ```
#[derive(Debug, PartialEq, Eq)]
#[must_use = "stamped vfork parent return must be converted into its DispatchOutcome"]
pub struct StampedVforkParentReturn {
    child_pid: i32,
}

impl StampedVforkParentReturn {
    /// Positive child PID to return to the vfork parent.
    pub const fn child_pid(&self) -> i32 {
        self.child_pid
    }

    /// Produce the canonical `DispatchOutcome::Returned { value: child_pid }`.
    pub fn into_return_outcome(self) -> DispatchOutcome {
        DispatchOutcome::Returned {
            value: i64::from(self.child_pid),
        }
    }
}

/// Sealed linear thread-exit verdict for a vfork parent terminated while
/// parked (#3948).
///
/// ```compile_fail,E0451
/// use carrick_kernel::dispatch::VforkParentThreadExit;
///
/// let _ = VforkParentThreadExit { code: 0 };
/// ```
///
/// ```compile_fail,E0616
/// use carrick_kernel::dispatch::VforkParentThreadExit;
///
/// fn mutate(exit: &mut VforkParentThreadExit) {
///     exit.code = 1;
/// }
/// ```
#[derive(Debug, PartialEq, Eq)]
#[must_use = "vfork parent thread exit must be forwarded without restoring the identity page"]
pub struct VforkParentThreadExit {
    code: i32,
}

impl VforkParentThreadExit {
    /// Thread exit status carried by the termination outcome.
    pub const fn code(&self) -> i32 {
        self.code
    }

    /// Produce the canonical `DispatchOutcome::ThreadExit { code }`.
    pub fn into_outcome(self) -> DispatchOutcome {
        DispatchOutcome::ThreadExit { code: self.code }
    }
}

/// Typed continuation-resume verdict for a parked vfork parent (#3948).
///
/// Validates both `child_pid > 0` and the resumed continuation outcome before
/// authorizing any identity-page restore or syscall completion.
#[derive(Debug, PartialEq, Eq)]
#[must_use = "vfork parent resume must either restore identity before returning or forward thread exit"]
pub enum VforkParentResume {
    /// The vfork child released the shared MM; restore the parent's identity
    /// page via [`VforkParentReturn::stamp_identity_page`] before returning
    /// `child_pid`.
    RestoreIdentityAndReturn(VforkParentReturn),
    /// The vfork parent was terminated while parked; forward `ThreadExit`
    /// without touching the identity page.
    ThreadExit(VforkParentThreadExit),
}

impl VforkParentResume {
    /// Classify a parked vfork parent's continuation resume outcome.
    ///
    /// Fails closed before any identity-page mutation if `child_pid <= 0`,
    /// `resumed` is `None`, or `resumed` is any outcome other than
    /// `DispatchOutcome::Returned` or `DispatchOutcome::ThreadExit`.
    pub fn from_outcome(
        child_pid: i32,
        resumed: Option<DispatchOutcome>,
    ) -> Result<Self, VforkParentResumeError> {
        if child_pid <= 0 {
            return Err(VforkParentResumeError::InvalidChildPid(child_pid));
        }
        match resumed {
            Some(DispatchOutcome::Returned { .. }) => {
                Ok(Self::RestoreIdentityAndReturn(VforkParentReturn {
                    child_pid,
                }))
            }
            Some(DispatchOutcome::ThreadExit { code }) => {
                Ok(Self::ThreadExit(VforkParentThreadExit { code }))
            }
            _ => Err(VforkParentResumeError::MissingReleaseCompletion),
        }
    }
}
