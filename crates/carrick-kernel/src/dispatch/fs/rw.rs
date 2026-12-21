//! Read and write operations: `read`, `write`, `readv`, `writev`,
//! `pread64`, `pwrite64`, `preadv`, `pwritev`, and `lseek`.
//! Split out of `dispatch/fs.rs` (WS-F3) as `impl SyscallDispatcher` methods.

use carrick_vfs::errno::HostSyscallResult as _;
use std::sync::Arc;

use carrick_abi::*;
use carrick_guest_mem::CurrentMmMemory;

use super::pipe::{PipeWriteNotification, PipeWriteOperation};
use super::*;
use crate::dispatch::fd_table::{
    DirListing, FileDescriptionWriteGuard, HostFdRef, HostFileIo, HostWriteKind,
};
use crate::dispatch::io_pipe::{
    HostPipeReadTarget, HostPipeWriteTarget, HostWaitRunner, read_host_pipe, read_host_pipe_at,
    write_host_pipe, write_host_pipe_at, write_host_pipe_guest, write_host_pipe_owned,
    write_host_pipe_owned_at,
};
use crate::dispatch::{SyscallHostWaitReleaser, WaitFdAuthority};
use crate::kernel::FileSlotNumber;
use crate::linux_abi::{
    LINUX_EAGAIN, LINUX_EBADF, LINUX_EFAULT, LINUX_EFBIG, LINUX_EINTR, LINUX_EINVAL, LINUX_ENXIO,
    LINUX_EOVERFLOW, LINUX_EPIPE, LINUX_ESPIPE, LINUX_O_ACCMODE, LINUX_O_WRONLY,
    LINUX_RLIM_INFINITY, LINUX_SEEK_CUR, LINUX_SEEK_DATA, LINUX_SEEK_END, LINUX_SEEK_HOLE,
    LINUX_SEEK_SET, LINUX_SIGXFSZ, LinuxOpenFlags,
};

enum PwritevPayloads {
    /// Zero-copy sources: `iovecs` point into guest memory retained by
    /// `reads` (same order), which must outlive every use of `iovecs`.
    Borrowed {
        iovecs: Vec<libc::iovec>,
        reads: Vec<carrick_guest_mem::HostRead>,
    },
    Staged(Vec<Vec<u8>>),
}

enum PwritevPrepareOutcome {
    Ready(PwritevPayloads),
    Suspended {
        staged_iovecs: Vec<Vec<u8>>,
        next_iovec: usize,
        suspension: Box<carrick_guest_mem::MemoryReadSuspension>,
    },
}

/// The payload of one `write(2)` to a host file: a private staged copy, or an
/// admitted guest source written through raw pointers (never a slice).
enum WriteSource<'a> {
    Staged(&'a [u8]),
    Guest(&'a carrick_guest_mem::HostRead),
}

/// A single copy-in write's source transfer, progress, and exact destination.
/// The functional lease keeps the description live if its numeric slot is
/// closed or reused while suspended on an owner-memory wait.
pub struct OwnedWriteCopyIn {
    pub(in crate::dispatch) target: WriteTarget,
    pub(in crate::dispatch) op: OwnedCopyInOperation,
    pub(in crate::dispatch) suspension: carrick_guest_mem::MemoryReadSuspension,
}

#[derive(::core::clone::Clone)]
pub(in crate::dispatch) struct WriteTarget {
    pub(in crate::dispatch) fd: i32,
    pub(in crate::dispatch) tid: crate::thread::ThreadId,
    pub(in crate::dispatch) thread: crate::kernel::ThreadKey,
    pub(in crate::dispatch) open_file: Option<OpenFile>,
    pub(in crate::dispatch) slot_authority: Option<crate::kernel::objects::FileSlotAuthority>,
    pub(in crate::dispatch) io_lease: Option<crate::kernel::objects::FileDescriptionFdLease>,
    pub(in crate::dispatch) stdio_was_closed: bool,
}

pub(in crate::dispatch) enum OwnedCopyInOperation {
    Write {
        length: usize,
    },
    Pwrite64 {
        length: usize,
        offset: i64,
    },
    Writev(WritevCopyInState),
    Pwritev {
        offset: i64,
        write_at_current: bool,
        phase: PwritevCopyInPhase,
    },
    Sendto {
        len: usize,
        flags: i32,
        dest_addr: u64,
        dest_len: u32,
        phase: crate::dispatch::net::send_recv::SendtoCopyInPhase,
    },
    Sendmsg {
        flags: i32,
        phase: crate::dispatch::net::send_recv::SendmsgCopyInPhase,
    },
}

pub(in crate::dispatch) enum PwritevCopyInPhase {
    Iovecs {
        iov_addr: u64,
        iovcnt: usize,
        iovecs: Vec<LinuxIovec>,
        total: u64,
    },
    Payloads {
        iovecs: Vec<LinuxIovec>,
        staged_iovecs: Vec<Vec<u8>>,
        next_iovec: usize,
    },
}

pub(in crate::dispatch) struct WritevCopyInState {
    pub(in crate::dispatch) iovecs: Vec<LinuxIovec>,
    pub(in crate::dispatch) nonblocking: bool,
    pub(in crate::dispatch) phase: WritevCopyInPhase,
}

pub(in crate::dispatch) enum WritevCopyInPhase {
    Iovecs {
        iov_addr: u64,
        iovcnt: usize,
        total: u64,
    },
    EventFd {
        state: Arc<EventFdState>,
        index: usize,
        total: usize,
    },
    EventFdTail {
        state: Arc<EventFdState>,
        first_value: u64,
        next_iovec: usize,
        tail: Vec<u8>,
        total: usize,
    },
    BoundedGather {
        next_iovec: usize,
        gathered: Vec<u8>,
    },
    PerIovec {
        iovec_index: usize,
        total: usize,
    },
    BlockingWriteTail {
        write: BlockingWrite,
        current_iovec_len: usize,
        next_iovec: usize,
        tail: Vec<u8>,
        total: usize,
    },
}

impl std::fmt::Debug for OwnedWriteCopyIn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OwnedWriteCopyIn")
            .field("wait", &self.suspension.wait)
            .finish_non_exhaustive()
    }
}

impl PartialEq for OwnedWriteCopyIn {
    fn eq(&self, other: &Self) -> bool {
        self.suspension.continuation == other.suspension.continuation
    }
}
impl Eq for OwnedWriteCopyIn {}

impl OwnedWriteCopyIn {
    pub fn wait(&self) -> &carrick_guest_mem::MemoryReadWait {
        &self.suspension.wait
    }
}

impl SyscallDispatcher {
    /// Resume an IPC operation retained across another party's held IPC
    /// lock ([`DispatchOutcome::IpcLockContended`]) once its release handed
    /// the waiting record back. It continues from its retained progress; it
    /// may meet a held lock again and return the same outcome.
    #[allow(clippy::too_many_arguments)]
    pub fn resume_ipc_lock_operation<M: CurrentMmMemory>(
        &self,
        kernel: &crate::kernel::KernelContext,
        request: SyscallRequest,
        pending: crate::kernel::continuation::ipc_lock::RetainedIpcLockOperation,
        memory: &mut M,
        reporter: &CompatReporter,
        thread: Option<ThreadCtx<'_>>,
        route: OrdinaryDispatchRoute<'_, '_>,
    ) -> Result<DispatchOutcome, DispatchError> {
        if request.number != pending.syscall() {
            tracing::error!("IPC lock continuation belongs to a different syscall");
            return Err(DispatchError::Errno(carrick_abi::LINUX_EIO));
        }
        let Some(pipe2) = pending.into_pipe2() else {
            return Err(DispatchError::Errno(carrick_abi::LINUX_EIO));
        };
        let mut cx = SyscallCtx {
            host_wait: route.host_wait,
            kernel,
            request,
            memory,
            reporter,
            thread,
            execution_lease: route.lease,
            mm_executor: route.mm_executor,
        };
        resources::with_captured_resources(kernel, || self.fs_view().resume_pipe2(&mut cx, pipe2))
    }

    /// Resume only this retained write's copy-in and completion. The saved
    /// request supplies syscall identity; the captured target supplies the
    /// description, so the numeric fd is never resolved again.
    #[allow(clippy::too_many_arguments)]
    pub fn resume_owned_write_copy_in<M: CurrentMmMemory>(
        &self,
        kernel: &crate::kernel::KernelContext,
        request: SyscallRequest,
        pending: Box<OwnedWriteCopyIn>,
        memory: &mut M,
        reporter: &CompatReporter,
        thread: Option<ThreadCtx<'_>>,
        route: OrdinaryDispatchRoute<'_, '_>,
    ) -> Result<DispatchOutcome, DispatchError> {
        let expected_match = matches!(
            (request.number, &pending.op),
            (
                carrick_abi::syscall::nr::WRITE,
                OwnedCopyInOperation::Write { .. },
            ) | (
                carrick_abi::syscall::nr::WRITEV,
                OwnedCopyInOperation::Writev(_),
            ) | (
                carrick_abi::syscall::nr::PWRITE64,
                OwnedCopyInOperation::Pwrite64 { .. },
            ) | (
                carrick_abi::syscall::nr::PWRITEV | carrick_abi::syscall::nr::PWRITEV2,
                OwnedCopyInOperation::Pwritev { .. },
            ) | (
                carrick_abi::syscall::nr::SENDTO,
                OwnedCopyInOperation::Sendto { .. },
            ) | (
                carrick_abi::syscall::nr::SENDMSG,
                OwnedCopyInOperation::Sendmsg { .. },
            )
        );
        if !expected_match {
            tracing::error!("write completion belongs to a different syscall");
            return Err(DispatchError::Errno(carrick_abi::LINUX_EIO));
        }
        let mut cx = SyscallCtx {
            host_wait: route.host_wait,
            kernel,
            request,
            memory,
            reporter,
            thread,
            execution_lease: route.lease,
            mm_executor: route.mm_executor,
        };
        resources::with_captured_resources(kernel, || {
            let rearm_target = pending
                .target
                .open_file
                .as_ref()
                .map(|open_file| Arc::clone(&open_file.description));
            resources::stage_io_rearm(kernel, crate::dispatch::net::IoRearm::write(rearm_target))?;
            let outcome = match &pending.op {
                OwnedCopyInOperation::Sendto { .. } | OwnedCopyInOperation::Sendmsg { .. } => {
                    self.net_view().resume_net_copy_in(&mut cx, pending)?
                }
                _ => self.fs_view().resume_write_copy_in(&mut cx, pending)?,
            };
            self.complete_io_rearm(kernel, &request, &outcome);
            Ok(outcome)
        })
    }
}

impl WriteSource<'_> {
    fn len(&self) -> usize {
        match self {
            Self::Staged(bytes) => bytes.len(),
            Self::Guest(read) => read.len(),
        }
    }
}

fn retained_executable_bytes(
    executable: &crate::dispatch::executable_authority::CurrentExecutable,
    offset: usize,
    max: usize,
) -> Result<Vec<u8>, LinuxErrno> {
    executable
        .source()
        .read_range(offset, max)
        .map_err(|error| {
            error
                .raw_os_error()
                .map(crate::host_to_linux_errno)
                .unwrap_or(LINUX_EIO)
        })
}

enum ReadIovecsOutcome {
    Ready(Vec<LinuxIovec>),
    Suspended {
        iovecs: Vec<LinuxIovec>,
        total: u64,
        suspension: Box<carrick_guest_mem::MemoryReadSuspension>,
    },
}

fn push_resumed_iovec(
    bytes: &[u8],
    iovecs: &mut Vec<LinuxIovec>,
    total: &mut u64,
) -> Result<(), LinuxErrno> {
    const SSIZE_MAX: u64 = i64::MAX as u64;
    let size = core::mem::size_of::<LinuxIovec>();
    let iovec = bytes
        .get(..size)
        .and_then(|slice| LinuxIovec::read_from_bytes(slice).ok())
        .ok_or(LINUX_EFAULT)?;
    if iovec.iov_len > SSIZE_MAX {
        return Err(LINUX_EINVAL);
    }
    *total = total.checked_add(iovec.iov_len).ok_or(LINUX_EINVAL)?;
    if *total > SSIZE_MAX {
        return Err(LINUX_EINVAL);
    }
    iovecs.push(iovec);
    Ok(())
}

enum IovecReadError {
    Errno(LinuxErrno),
    Memory(Box<MemoryError>),
}
impl IovecReadError {
    fn legacy_errno(self) -> LinuxErrno {
        match self {
            Self::Errno(errno) => errno,
            Self::Memory(_) => LINUX_EFAULT,
        }
    }
    fn into_outcome(self) -> DispatchOutcome {
        match self {
            Self::Errno(errno) => DispatchOutcome::errno(errno),
            Self::Memory(error) => DispatchOutcome::from_owner_memory_error(*error)
                .unwrap_or_else(|| DispatchOutcome::errno(LINUX_EFAULT)),
        }
    }
}
impl From<LinuxErrno> for IovecReadError {
    fn from(errno: LinuxErrno) -> Self {
        Self::Errno(errno)
    }
}
impl From<IovecReadError> for DispatchError {
    fn from(error: IovecReadError) -> Self {
        Self::Errno(error.legacy_errno())
    }
}

fn read_iovecs_from(
    memory: &impl CurrentMmMemory,
    address: u64,
    count: usize,
    mut iovecs: Vec<LinuxIovec>,
    mut total: u64,
) -> Result<ReadIovecsOutcome, IovecReadError> {
    if count > LINUX_IOV_MAX {
        return Err(LINUX_EINVAL.into());
    }
    let size = core::mem::size_of::<LinuxIovec>();
    while iovecs.len() < count {
        let index = iovecs.len();
        let offset = index
            .checked_mul(size)
            .and_then(|offset| u64::try_from(offset).ok())
            .ok_or(LINUX_EINVAL)?;
        let iovec_address = address.checked_add(offset).ok_or(LINUX_EFAULT)?;
        if iovec_address == 0 {
            return Err(LINUX_EFAULT.into());
        }
        let iov_bytes = match memory.read_bytes(iovec_address, size) {
            Ok(bytes) => bytes,
            Err(MemoryError::ReadSuspended(suspension)) => {
                return Ok(ReadIovecsOutcome::Suspended {
                    iovecs,
                    total,
                    suspension,
                });
            }
            Err(error) => return Err(IovecReadError::Memory(Box::new(error))),
        };
        push_resumed_iovec(&iov_bytes, &mut iovecs, &mut total)?;
    }
    Ok(ReadIovecsOutcome::Ready(iovecs))
}

fn prepare_pwritev_payloads(
    memory: &impl CurrentMmMemory,
    iovecs: &[LinuxIovec],
) -> Result<PwritevPrepareOutcome, LinuxErrno> {
    let mut borrowed_iovecs = Vec::with_capacity(iovecs.len());
    let mut reads = Vec::with_capacity(iovecs.len());
    let mut all_borrowed = true;
    for iovec in iovecs {
        let iov_len = usize::try_from(iovec.iov_len).map_err(|_| LINUX_EINVAL)?;
        if iov_len == 0 {
            continue;
        }
        let Some(read) = memory.host_read(iovec.iov_base, iov_len) else {
            all_borrowed = false;
            break;
        };
        borrowed_iovecs.push(libc::iovec {
            iov_base: read.as_ptr() as *mut libc::c_void,
            iov_len,
        });
        reads.push(read);
    }
    if all_borrowed {
        return Ok(PwritevPrepareOutcome::Ready(PwritevPayloads::Borrowed {
            iovecs: borrowed_iovecs,
            reads,
        }));
    }
    drop(reads);

    stage_pwritev_payloads_from(memory, iovecs, Vec::with_capacity(iovecs.len()), 0)
}

fn stage_pwritev_payloads_from(
    memory: &impl CurrentMmMemory,
    iovecs: &[LinuxIovec],
    mut staged_iovecs: Vec<Vec<u8>>,
    start_index: usize,
) -> Result<PwritevPrepareOutcome, LinuxErrno> {
    for (offset, iovec) in iovecs[start_index..].iter().enumerate() {
        let idx = start_index + offset;
        let iov_len = usize::try_from(iovec.iov_len).map_err(|_| LINUX_EINVAL)?;
        // A zero-length iovec segment is permitted and must NOT fault, even
        // with a NULL/invalid base.
        if iov_len == 0 {
            staged_iovecs.push(Vec::new());
            continue;
        }
        match memory.read_bytes(iovec.iov_base, iov_len) {
            Ok(bytes) => staged_iovecs.push(bytes),
            Err(MemoryError::ReadSuspended(suspension)) => {
                return Ok(PwritevPrepareOutcome::Suspended {
                    staged_iovecs,
                    next_iovec: idx + 1,
                    suspension,
                });
            }
            Err(_) => return Err(LINUX_EFAULT),
        }
    }
    Ok(PwritevPrepareOutcome::Ready(PwritevPayloads::Staged(
        staged_iovecs,
    )))
}

struct PreparedReadvTargets {
    host_iovecs: Vec<libc::iovec>,
    guest_ranges: Vec<carrick_guest_mem::HostWriteRange>,
}

fn prepare_readv_targets(
    memory: &mut impl CurrentMmMemory,
    iovecs: &[LinuxIovec],
) -> Result<Option<PreparedReadvTargets>, LinuxErrno> {
    let mut borrowed_iovecs = Vec::with_capacity(iovecs.len());
    let mut guest_ranges = Vec::with_capacity(iovecs.len());
    for iovec in iovecs {
        let iov_len = usize::try_from(iovec.iov_len).map_err(|_| LINUX_EINVAL)?;
        if iov_len == 0 {
            continue;
        }
        let Some(ptr) = memory.host_ptr_for_write(iovec.iov_base, iov_len) else {
            return Ok(None);
        };
        borrowed_iovecs.push(libc::iovec {
            iov_base: ptr as *mut libc::c_void,
            iov_len,
        });
        guest_ranges.push(carrick_guest_mem::HostWriteRange {
            guest: carrick_guest_mem::GuestVa::new(iovec.iov_base),
            len: iov_len,
            host: carrick_guest_mem::HostVa::new(ptr as usize),
        });
    }
    Ok(Some(PreparedReadvTargets {
        host_iovecs: borrowed_iovecs,
        guest_ranges,
    }))
}

fn write_eventfd(this: &FsView<'_>, bytes: &[u8], state: &EventFdState) -> DispatchOutcome {
    this.cross.write_eventfd(bytes, state)
}

#[cfg(target_os = "macos")]
pub(crate) fn punch_host_file_hole(
    raw_fd: libc::c_int,
    offset: u64,
    length: u64,
) -> Result<(), LinuxErrno> {
    if length == 0 {
        return Ok(());
    }
    let punch = libc::fpunchhole_t {
        fp_flags: 0,
        reserved: 0,
        fp_offset: offset as libc::off_t,
        fp_length: length as libc::off_t,
    };
    let rc = unsafe { libc::fcntl(raw_fd, libc::F_PUNCHHOLE, &punch) };
    if rc < 0 {
        let errno = std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO);
        Err(crate::host_to_linux_errno(errno))
    } else {
        Ok(())
    }
}

/// `fallocate(FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE)` of a host file,
/// served exactly (#2975 r36): `[offset, offset + length)` reads back as
/// zeros and the size never changes. A Linux host punches the hole itself
/// (its own errno, e.g. `EOPNOTSUPP` on a filesystem without holes, is the
/// answer a Linux guest gets on that filesystem).
#[cfg(target_os = "linux")]
pub(crate) fn zero_host_file_range(
    raw_fd: libc::c_int,
    offset: u64,
    length: u64,
) -> Result<(), LinuxErrno> {
    if length == 0 {
        return Ok(());
    }
    let off = libc::off_t::try_from(offset).map_err(|_| LINUX_EFBIG)?;
    let len = libc::off_t::try_from(length).map_err(|_| LINUX_EFBIG)?;
    // SAFETY: a plain host call on a descriptor the caller keeps open.
    let rc = unsafe {
        libc::fallocate(
            raw_fd,
            libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
            off,
            len,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(crate::host_to_linux_errno(
            std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO),
        ))
    }
}

/// `fallocate(FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE)` of a host file
/// without Linux's `fallocate`, served exactly (#2975 r36): the range,
/// clamped to the current end of file, reads back as zeros and the size
/// never changes. macOS deallocates the whole blocks inside the range
/// (`F_PUNCHHOLE`) and writes zeros over the partial blocks at its edges;
/// other hosts write zeros.
#[cfg(not(target_os = "linux"))]
pub(crate) fn zero_host_file_range(
    raw_fd: libc::c_int,
    offset: u64,
    length: u64,
) -> Result<(), LinuxErrno> {
    let host_errno = || {
        crate::host_to_linux_errno(
            std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO),
        )
    };
    let mut st: libc::stat = unsafe { core::mem::zeroed() };
    // SAFETY: `fstat` writes the whole record on success.
    if unsafe { libc::fstat(raw_fd, &mut st) } != 0 {
        return Err(host_errno());
    }
    let eof = u64::try_from(st.st_size).unwrap_or(0);
    let start = offset.min(eof);
    let end = offset.saturating_add(length).min(eof);
    if end <= start {
        return Ok(());
    }
    #[cfg(target_os = "macos")]
    let (head_end, tail_start) = {
        let blksize = u64::try_from(st.st_blksize)
            .ok()
            .filter(|b| *b > 0)
            .unwrap_or(4096);
        let first_whole = start.div_ceil(blksize) * blksize;
        let last_whole = end / blksize * blksize;
        if last_whole > first_whole {
            punch_host_file_hole(raw_fd, first_whole, last_whole - first_whole)?;
            (first_whole, last_whole)
        } else {
            (end, end)
        }
    };
    #[cfg(not(target_os = "macos"))]
    let (head_end, tail_start) = (end, end);
    let zeros = [0u8; 65536];
    for (mut cur, to) in [(start, head_end), (tail_start, end)] {
        while cur < to {
            let chunk = usize::try_from(to - cur)
                .unwrap_or(usize::MAX)
                .min(zeros.len());
            let at = libc::off_t::try_from(cur).map_err(|_| LINUX_EFBIG)?;
            // SAFETY: `zeros` provides `chunk` readable bytes.
            let n = unsafe { libc::pwrite(raw_fd, zeros.as_ptr().cast(), chunk, at) };
            if n < 0 {
                if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(host_errno());
            }
            if n == 0 {
                return Err(LINUX_EIO);
            }
            cur += n as u64;
        }
    }
    Ok(())
}

#[cfg(target_os = "macos")]
pub(crate) fn punch_unwritten_host_blocks(
    raw_fd: libc::c_int,
    old_len: u64,
    write_offset: u64,
) -> Result<(), LinuxErrno> {
    if write_offset <= old_len {
        return Ok(());
    }
    let mut st: libc::stat = unsafe { core::mem::zeroed() };
    let blksize = if unsafe { libc::fstat(raw_fd, &mut st) } == 0 && st.st_blksize > 0 {
        st.st_blksize as u64
    } else {
        4096
    };
    // Whole-block alignment: filesystems allocate and punch in discrete
    // block units (clusters/pages). Sub-block ranges cannot be unallocated
    // independently without deallocating data belonging to neighboring bytes.
    // Only full unwritten blocks strictly between old_len and write_offset
    // are punched: punch_start rounds up past old_len, punch_end rounds down
    // before write_offset.
    let punch_start = old_len.saturating_add(blksize - 1) / blksize * blksize;
    let punch_end = (write_offset / blksize) * blksize;
    if punch_end > punch_start {
        punch_host_file_hole(raw_fd, punch_start, punch_end - punch_start)?;
    }
    Ok(())
}

#[cfg(not(target_os = "macos"))]
#[inline]
pub(crate) fn punch_unwritten_host_blocks(
    _raw_fd: std::os::raw::c_int,
    _old_len: u64,
    _write_offset: u64,
) -> Result<(), LinuxErrno> {
    Ok(())
}

/// Commit bytes at an offset into an open file description, updating both the
/// description's contents and the underlying filesystem backend uniformly across
/// host writes and EL1 recall.
pub(crate) fn commit_bytes_at_offset(
    open: &mut OpenDescription,
    offset: u64,
    bytes: &[u8],
    rootfs_vfs: Option<&carrick_vfs::RootFsVfs>,
) -> Result<usize, LinuxErrno> {
    match open {
        OpenDescription::File {
            path,
            contents,
            metadata,
            writable,
            ..
        } => {
            if !*writable {
                return Err(LINUX_EBADF);
            }
            let end = offset.checked_add(bytes.len() as u64).ok_or(LINUX_EFBIG)?;
            if !contents.accepts_len(end) {
                return Err(LINUX_EFBIG);
            }
            let written = contents.write_at(offset, bytes)?;
            let cur_len = contents.len().unwrap_or(0) as usize;
            let new_len = cur_len.max(offset as usize + written);
            metadata.size = new_len;
            if let Some(vfs) = rootfs_vfs {
                if super::rewrites_by_path(path, contents) {
                    vfs.write_file_range(path, offset as usize, &bytes[..written], new_len)
                        .map_err(|e| match e {
                            carrick_vfs::fs_backend::BackendError::Host(err)
                            | carrick_vfs::fs_backend::BackendError::Namespace(err) => err,
                            carrick_vfs::fs_backend::BackendError::Invalid => LINUX_EINVAL,
                            carrick_vfs::fs_backend::BackendError::Unsupported => LINUX_ENOTSUP,
                            carrick_vfs::fs_backend::BackendError::Io => LINUX_EIO,
                        })?;
                    vfs.notify_inode_changed(path, None);
                }
            }
            Ok(written)
        }
        OpenDescription::HostFile {
            host_fd,
            metadata,
            writable,
            ..
        } => {
            if !*writable {
                return Err(LINUX_EBADF);
            }
            let res = carrick_vfs::host_size::write_admitted(
                std::os::fd::AsFd::as_fd(host_fd),
                |fd| unsafe {
                    libc::pwrite(
                        std::os::fd::AsRawFd::as_raw_fd(&fd),
                        bytes.as_ptr() as *const libc::c_void,
                        bytes.len(),
                        offset as libc::off_t,
                    )
                },
            );
            if res < 0 {
                return Err(crate::host_to_linux_errno(
                    std::io::Error::last_os_error()
                        .raw_os_error()
                        .unwrap_or(libc::EIO),
                ));
            }
            let written = res as usize;
            metadata.size = metadata.size.max(offset as usize + written);
            Ok(written)
        }
        _ => Err(LINUX_EBADF),
    }
}

/// Guest-visible aggregate boundary completed by the in-memory pipe iterator
/// before it encounters a later writev copy fault. Linux copies in guest-page
/// blocks across iovecs, so the partial final block is not published.
fn writev_pipe_fault_boundary(
    total_before_current: usize,
    current_len: usize,
    tail_len: usize,
) -> usize {
    total_before_current
        .saturating_add(current_len)
        .saturating_add(tail_len)
        / crate::dispatch::fs::pipe::PIPE_BUF
        * crate::dispatch::fs::pipe::PIPE_BUF
}

/// A guest task's `read(2)` state that only a task has: its kernel context,
/// thread registry and reporter, the slot it read through and that slot's
/// lease, and its host-wait runner.
pub(in crate::dispatch) struct TaskRead<'t> {
    kernel: &'t crate::kernel::KernelContext,
    registry: Option<&'t crate::thread::ThreadRegistry>,
    reporter: &'t crate::compat::CompatReporter,
    files: &'t Arc<crate::kernel::FileTable>,
    slot_authority: crate::kernel::objects::FileSlotAuthority,
    read_lease: Option<crate::kernel::objects::FileDescriptionFdLease>,
    fd: Fd,
    tid: crate::thread::ThreadId,
    host_wait: Option<&'t (dyn HostWaitRunner + 't)>,
    completion_binding: Option<&'t crate::kernel::continuation::output::ExactCompletionBinding>,
}

/// Sequential `read(2)` of a host file description: the host advances the
/// shared offset. `kernel` admits an owner-memory copyout; without it the
/// destination must be a carrier buffer.
#[allow(clippy::too_many_arguments)]
fn read_host_file_sequential<M: CurrentMmMemory>(
    open: &mut OpenDescription,
    kernel: Option<&crate::kernel::KernelContext>,
    memory: &mut M,
    address: u64,
    length: usize,
    nonblocking: bool,
    authority: crate::dispatch::io_pipe::HostPipeAuthority,
    host_wait: Option<&dyn HostWaitRunner>,
    completion_binding: Option<&crate::kernel::continuation::output::ExactCompletionBinding>,
) -> Result<DispatchOutcome, DispatchError> {
    let Some(host_io) = HostFileIo::from_write(open) else {
        return Ok(DispatchOutcome::errno(LINUX_EBADF));
    };
    let length = bounded_staging_len(GuestLen(length));
    let host_fd_raw = host_io.raw();
    host_io.record_sequential_io();
    let target = HostPipeReadTarget::new(host_fd_raw, None, nonblocking, authority)
        .with_host_wait(host_wait)
        .with_completion_binding(completion_binding);
    match kernel {
        Some(kernel) => read_host_pipe(kernel, memory, address, length, target),
        None => crate::dispatch::io_pipe::read_host_pipe_unowned(memory, address, length, target),
    }
}

/// A `write(2)` of an in-memory `File` description's bytes still to be
/// written back to the filesystem backend.
pub(super) enum FileWriteback {
    Range {
        path: String,
        offset: usize,
        bytes: Vec<u8>,
        final_size: usize,
    },
}

/// Who a host-file write runs for: a guest task's `write(2)`, or the native
/// host-file venue's carrier.
enum HostFileWriter<'c, 'k, M: CurrentMmMemory> {
    Task {
        cx: &'c mut SyscallCtx<'k, M>,
        tid: crate::thread::ThreadId,
        slot_authority: Option<crate::kernel::objects::FileSlotAuthority>,
    },
    Carrier(CarrierWrite),
}

/// Admission of a description write on the native venue's carrier, which
/// has no task to signal (`SIGXFSZ`) or park and no task to name in a
/// watcher's event. Built only by [`FsView::write_description_from_carrier`]
/// once a regular-file target's writer reported an unlimited
/// `RLIMIT_FSIZE` and no watch covers the target.
struct CarrierWrite(());

/// A carrier write's result.
pub(in crate::dispatch) enum CarrierWritten {
    Done(DispatchOutcome),
    /// The write needs the writer's task (its `RLIMIT_FSIZE` is finite, a
    /// watch covers the file, or the description is a kind only a task
    /// writes): the ring answers a counted ENOSYS.
    NeedsTask,
}

/// Copy a `read_description` result to the reader and report its length:
/// the one user-memory write both the task and carrier halves share.
fn deliver_read<M: CurrentMmMemory>(
    memory: &mut M,
    address: u64,
    read_len: usize,
    bytes: &[u8],
) -> Result<DispatchOutcome, DispatchError> {
    let outcome = DispatchOutcome::returned_len_or_errno(read_len);
    memory.write_bytes(address, bytes)?;
    Ok(outcome)
}

/// `read(2)`/`pread64(2)` of `length` bytes from a synthetic device:
/// `/dev/null` is at end of file, `/dev/zero` and `/dev/full` read zeros,
/// the random devices read random bytes.
fn read_synthetic_device(
    context: Option<&crate::kernel::KernelContext>,
    memory: &mut impl CurrentMmMemory,
    kind: &carrick_vfs::SyntheticDeviceKind,
    address: u64,
    length: usize,
) -> Result<DispatchOutcome, DispatchError> {
    use carrick_vfs::SyntheticDeviceKind;
    let (copied, refusal) =
        read_from_repeatable_at(context, memory, address, length, &mut 0, |_, bytes| {
            match kind {
                SyntheticDeviceKind::Null => return Ok(0),
                SyntheticDeviceKind::Zero | SyntheticDeviceKind::Full => bytes.fill(0),
                SyntheticDeviceKind::Random | SyntheticDeviceKind::Urandom => {
                    random_device_bytes(bytes);
                }
            }
            Ok(bytes.len())
        })?;
    Ok(refusal.unwrap_or_else(|| DispatchOutcome::returned_len_or_errno(copied)))
}

/// `write(2)` on a synthetic device: `/dev/full` is full, the rest swallow.
fn synthetic_device_write(kind: &carrick_vfs::SyntheticDeviceKind, len: usize) -> DispatchOutcome {
    match kind {
        carrick_vfs::SyntheticDeviceKind::Full => DispatchOutcome::errno(LINUX_ENOSPC),
        _ => DispatchOutcome::returned_len_or_errno(len),
    }
}

/// `write(2)` into an in-memory `File` description at its offset. `fsize`
/// is the caller's `RLIMIT_FSIZE` admission of `len` bytes at an offset.
/// Returns the outcome and the range to write back.
pub(super) fn write_file_description(
    description: &crate::kernel::FileDescription,
    open: &mut OpenDescription,
    bytes: &[u8],
    fsize: impl FnOnce(u64, usize) -> Result<usize, LinuxErrno>,
) -> Result<(DispatchOutcome, Option<FileWriteback>), LinuxErrno> {
    let OpenDescription::File {
        path,
        contents,
        offset,
        writable,
        metadata,
        ..
    } = open
    else {
        return Err(LINUX_EBADF);
    };
    if !*writable {
        return Err(LINUX_EBADF);
    }
    let cur_len = contents.len()? as usize;
    // O_APPEND: each write first moves the offset to the end of the file
    // (open(2)), as the host-file and in-memory-file writes already do.
    if LinuxOpenFlags::from_bits_truncate(description.common().status_flags())
        .contains(LinuxOpenFlags::APPEND)
    {
        *offset = cur_len;
    }
    // memfd write seals: F_SEAL_WRITE → EPERM; F_SEAL_GROW
    // → EPERM when the write would extend the file.
    memfd_seal_write_check(description.common().seals(), *offset, bytes.len(), cur_len)?;
    let bytes = &bytes[..fsize(*offset as u64, bytes.len())?.min(bytes.len())];
    let write_offset = *offset;
    let written = write_into_file_contents(contents, offset, bytes)?;
    let new_len = match contents.len() {
        Ok(l) => l as usize,
        Err(errno) if written == 0 => return Err(errno),
        Err(_) => cur_len.max(write_offset.saturating_add(written)),
    };
    metadata.size = new_len;
    let writeback = super::rewrites_by_path(path, contents).then(|| FileWriteback::Range {
        path: path.clone(),
        offset: write_offset,
        bytes: bytes[..written.min(bytes.len())].to_vec(),
        final_size: new_len,
    });
    Ok((DispatchOutcome::returned_len_or_errno(written), writeback))
}

/// The shared start of a description write.
enum DescriptionWrite<'d> {
    /// A host file, written.
    Done(DispatchOutcome),
    /// Any other kind: its write guard and fd lease, for the writer's own
    /// arms.
    Other(
        FileDescriptionWriteGuard<'d>,
        crate::kernel::objects::FileDescriptionFdLease,
    ),
}

impl<'a> FsView<'a> {
    /// Take the one write guard of `description` for `write(2)` or the
    /// native venue's carrier, and write a host file through
    /// [`Self::write_host_file`].
    fn begin_description_write<'d, M: CurrentMmMemory>(
        &self,
        writer: HostFileWriter<'_, '_, M>,
        description: &'d Arc<crate::kernel::FileDescription>,
        io_lease: crate::kernel::objects::FileDescriptionFdLease,
        source: WriteSource<'_>,
        nonblocking: bool,
    ) -> Result<DescriptionWrite<'d>, DispatchError> {
        let Some(mut open) = crate::kernel::FileDescription::write_for_io(description) else {
            return Ok(DescriptionWrite::Done(DispatchOutcome::errno(LINUX_EBADF)));
        };
        if !matches!(&*open, OpenDescription::HostFile { .. }) {
            return Ok(DescriptionWrite::Other(open, io_lease));
        }
        drop(io_lease);
        self.write_host_file(writer, source, description, &mut open, nonblocking)
            .map(DescriptionWrite::Done)
    }

    pub(super) fn apply_file_writeback(&self, writeback: Option<FileWriteback>) {
        if let Some(FileWriteback::Range {
            path,
            offset,
            bytes,
            final_size,
        }) = writeback
        {
            let _ = self
                .fs
                .rootfs_vfs
                .write_file_range(&path, offset, &bytes, final_size);
        }
    }

    /// `write(2)` on a description the native host-file venue opened: the
    /// syscall handler's own description cores, for the kinds that venue
    /// opens and a carrier can serve (host files, in-memory files and
    /// synthetic devices). The description's offset and `O_APPEND` apply
    /// as for any writer; a short write returns its count.
    /// `writer_file_size_limit` is the writer's own `RLIMIT_FSIZE` soft
    /// limit as its ring stamped it in the record; a regular file is
    /// written only when that is unlimited (the carrier can neither raise
    /// `SIGXFSZ` nor enforce another process's limit).
    pub(in crate::dispatch) fn write_description_from_carrier(
        &self,
        writer_file_size_limit: u64,
        description: &Arc<crate::kernel::FileDescription>,
        bytes: &[u8],
        offset: Option<i64>,
    ) -> Result<CarrierWritten, DispatchError> {
        // RLIMIT_FSIZE and watcher events apply to regular files only.
        let Some(regular) = description.inspect_kind(|open| match open {
            OpenDescription::HostFile { .. } | OpenDescription::File { .. } => {
                Some(open.open_path().map(str::to_owned))
            }
            _ => None,
        }) else {
            return Ok(CarrierWritten::NeedsTask);
        };
        if let Some(path) = regular {
            let watched = match path {
                Some(path) => self.watches_cover(&path),
                None => {
                    !self.fs.inotify_registry.is_empty()
                        || !self.fs.fanotify_registry.is_empty()
                        || !self.fs.dnotify_registry.lock().is_empty()
                }
            };
            if writer_file_size_limit != LINUX_RLIM_INFINITY || watched {
                return Ok(CarrierWritten::NeedsTask);
            }
        }
        let admitted = CarrierWrite(());
        let nonblocking = LinuxOpenFlags::from_bits_truncate(description.common().status_flags())
            .contains(LinuxOpenFlags::NONBLOCK);
        let Some(io_lease) = description.retain_fd_lease() else {
            return Ok(CarrierWritten::Done(DispatchOutcome::errno(LINUX_EBADF)));
        };
        if let Some(offset) = offset {
            return self
                .pwrite64(
                    HostFileWriter::<'_, '_, super::super::outcome::LinearMemory>::Carrier(
                        admitted,
                    ),
                    description,
                    bytes.to_vec(),
                    bytes.len(),
                    offset,
                )
                .map(CarrierWritten::Done);
        }
        let _materialized_resize = self.lock_materialized_file_write(description);
        let (mut open, io_lease) = match self.begin_description_write(
            HostFileWriter::<'_, '_, super::super::outcome::LinearMemory>::Carrier(admitted),
            description,
            io_lease,
            WriteSource::Staged(bytes),
            nonblocking,
        )? {
            DescriptionWrite::Done(outcome) => return Ok(CarrierWritten::Done(outcome)),
            DescriptionWrite::Other(open, io_lease) => (open, io_lease),
        };
        let (outcome, writeback) = match &mut *open {
            OpenDescription::SyntheticDevice { kind, .. } => {
                return Ok(CarrierWritten::Done(synthetic_device_write(
                    kind,
                    bytes.len(),
                )));
            }
            // The writer's limit is unlimited (checked above).
            file @ OpenDescription::File { .. } => {
                match write_file_description(description, file, bytes, |_, len| Ok(len)) {
                    Ok(written) => written,
                    Err(errno) => {
                        return Ok(CarrierWritten::Done(DispatchOutcome::errno(errno)));
                    }
                }
            }
            _ => return Ok(CarrierWritten::NeedsTask),
        };
        drop(open);
        drop(io_lease);
        self.apply_file_writeback(writeback);
        Ok(CarrierWritten::Done(outcome))
    }

    fn suspend_write_copy_in(
        &self,
        target: WriteTarget,
        op: OwnedCopyInOperation,
        suspension: carrick_guest_mem::MemoryReadSuspension,
    ) -> DispatchOutcome {
        DispatchOutcome::WriteCopyInSuspended(Box::new(OwnedWriteCopyIn {
            target,
            op,
            suspension,
        }))
    }

    pub(in crate::dispatch) fn resume_write_copy_in<M: CurrentMmMemory>(
        &self,
        cx: &mut SyscallCtx<'_, M>,
        mut pending: Box<OwnedWriteCopyIn>,
    ) -> Result<DispatchOutcome, DispatchError> {
        if pending.target.thread != cx.kernel.thread().key() {
            tracing::error!("resumed write under a different thread authority");
            return Err(DispatchError::Errno(carrick_abi::LINUX_EIO));
        }
        let bytes = match cx
            .memory
            .resume_read(pending.suspension.continuation.clone())
        {
            Ok(bytes) => bytes,
            Err(MemoryError::ReadSuspended(suspension)) => {
                pending.suspension = *suspension;
                return Ok(DispatchOutcome::WriteCopyInSuspended(pending));
            }
            Err(_) => {
                return match pending.op {
                    OwnedCopyInOperation::Writev(WritevCopyInState {
                        phase:
                            WritevCopyInPhase::EventFd { total, .. }
                            | WritevCopyInPhase::PerIovec { total, .. },
                        ..
                    }) if total > 0 => Ok(DispatchOutcome::returned_len_or_errno(total)),
                    OwnedCopyInOperation::Writev(WritevCopyInState {
                        nonblocking,
                        phase: WritevCopyInPhase::BoundedGather { gathered, .. },
                        ..
                    }) => {
                        let faulted = gathered.is_empty();
                        self.complete_bounded_host_writev(
                            cx,
                            &pending.target,
                            nonblocking,
                            gathered,
                            faulted,
                        )
                    }
                    OwnedCopyInOperation::Writev(WritevCopyInState {
                        phase:
                            WritevCopyInPhase::EventFdTail {
                                state,
                                first_value,
                                tail,
                                total,
                                ..
                            },
                        ..
                    }) => {
                        let Some(lease) = pending.target.io_lease.or_else(|| {
                            pending
                                .target
                                .open_file
                                .as_ref()?
                                .description
                                .retain_fd_lease()
                        }) else {
                            return Ok(DispatchOutcome::errno(LINUX_EBADF));
                        };
                        Ok(DispatchOutcome::BlockingWrite(
                            BlockingWrite::eventfd(state, lease, first_value, pending.target.tid)
                                .with_writev_tail(tail, total),
                        ))
                    }
                    OwnedCopyInOperation::Writev(WritevCopyInState {
                        phase:
                            WritevCopyInPhase::BlockingWriteTail {
                                write,
                                current_iovec_len,
                                tail,
                                total,
                                ..
                            },
                        ..
                    }) => {
                        let boundary =
                            writev_pipe_fault_boundary(total, current_iovec_len, tail.len());
                        let write = match &write.target {
                            crate::dispatch::outcome::BlockingWriteTarget::InMemoryPipe(_) => {
                                write.with_in_memory_pipe_writev_boundary(tail, total, boundary)
                            }
                            crate::dispatch::outcome::BlockingWriteTarget::Host(_) => {
                                write.with_writev_tail(tail, total)
                            }
                            crate::dispatch::outcome::BlockingWriteTarget::EventFd(_) => write,
                        };
                        Ok(DispatchOutcome::BlockingWrite(write))
                    }
                    _ => Ok(DispatchOutcome::errno(LINUX_EFAULT)),
                };
            }
        };
        match pending.op {
            OwnedCopyInOperation::Write { length } => {
                let WriteTarget {
                    fd,
                    tid,
                    open_file,
                    slot_authority,
                    io_lease,
                    stdio_was_closed,
                    ..
                } = pending.target;
                self.write(
                    cx,
                    fd,
                    length,
                    tid,
                    open_file,
                    slot_authority,
                    None,
                    false,
                    &bytes,
                    io_lease,
                    stdio_was_closed,
                )
            }
            OwnedCopyInOperation::Pwrite64 { length, offset } => {
                self.pwrite64_from_task(cx, pending.target, bytes, length, offset)
            }
            OwnedCopyInOperation::Writev(state) => {
                self.resume_writev_copy_in(cx, pending.target, state, bytes)
            }
            OwnedCopyInOperation::Pwritev {
                offset,
                write_at_current,
                phase,
            } => match phase {
                PwritevCopyInPhase::Iovecs {
                    iov_addr,
                    iovcnt,
                    mut iovecs,
                    mut total,
                } => {
                    if let Err(errno) = push_resumed_iovec(&bytes, &mut iovecs, &mut total) {
                        return Ok(DispatchOutcome::errno(errno));
                    }
                    let iovecs =
                        match read_iovecs_from(&*cx.memory, iov_addr, iovcnt, iovecs, total) {
                            Ok(ReadIovecsOutcome::Ready(iovecs)) => iovecs,
                            Ok(ReadIovecsOutcome::Suspended {
                                iovecs,
                                total,
                                suspension,
                            }) => {
                                return Ok(self.suspend_write_copy_in(
                                    pending.target,
                                    OwnedCopyInOperation::Pwritev {
                                        offset,
                                        write_at_current,
                                        phase: PwritevCopyInPhase::Iovecs {
                                            iov_addr,
                                            iovcnt,
                                            iovecs,
                                            total,
                                        },
                                    },
                                    *suspension,
                                ));
                            }
                            Err(error) => return Ok(DispatchOutcome::errno(error.legacy_errno())),
                        };
                    self.pwritev_from_iovecs(cx, pending.target, iovecs, offset, write_at_current)
                }
                PwritevCopyInPhase::Payloads {
                    iovecs,
                    mut staged_iovecs,
                    next_iovec,
                } => {
                    staged_iovecs.push(bytes);
                    let payloads = match stage_pwritev_payloads_from(
                        &*cx.memory,
                        &iovecs,
                        staged_iovecs,
                        next_iovec,
                    ) {
                        Ok(PwritevPrepareOutcome::Ready(payloads)) => payloads,
                        Ok(PwritevPrepareOutcome::Suspended {
                            staged_iovecs,
                            next_iovec,
                            suspension,
                        }) => {
                            return Ok(self.suspend_write_copy_in(
                                pending.target,
                                OwnedCopyInOperation::Pwritev {
                                    offset,
                                    write_at_current,
                                    phase: PwritevCopyInPhase::Payloads {
                                        iovecs,
                                        staged_iovecs,
                                        next_iovec,
                                    },
                                },
                                *suspension,
                            ));
                        }
                        Err(errno) => return Ok(DispatchOutcome::errno(errno)),
                    };
                    self.pwritev(
                        cx,
                        pending.target,
                        iovecs,
                        payloads,
                        offset,
                        write_at_current,
                    )
                }
            },
            OwnedCopyInOperation::Sendto { .. } | OwnedCopyInOperation::Sendmsg { .. } => {
                tracing::error!("fs copy-in resume received socket operation");
                Err(DispatchError::Errno(carrick_abi::LINUX_EIO))
            }
        }
    }

    /// The RLIMIT_FSIZE soft cap the guest set via setrlimit/prlimit64, or
    /// `None` when unset / RLIM_INFINITY. A write whose bytes would land past
    /// this offset is EFBIG + SIGXFSZ on Linux (llseek01). Stored in the
    /// per-process override table (RLIMIT_FSIZE == resource 1).
    fn fsize_soft_limit(&self) -> Option<u64> {
        let limit = self.task_rlimits().get(carrick_abi::LinuxResource::Fsize);
        (limit.rlim_cur != LINUX_RLIM_INFINITY).then_some(limit.rlim_cur)
    }

    /// Enforce RLIMIT_FSIZE for a regular-file write starting at `offset` that
    /// would carry `len` bytes. Returns the permitted prefix length, or EFBIG
    /// (after queuing SIGXFSZ) when the write starts at or beyond the soft cap.
    /// A straddling write is truncated to the cap, as Linux requires.
    fn fsize_write_len<M: CurrentMmMemory>(
        &self,
        cx: &SyscallCtx<M>,
        offset: u64,
        len: usize,
    ) -> Result<usize, LinuxErrno> {
        if len == 0 {
            return Ok(0);
        }
        let Some(limit) = self.fsize_soft_limit() else {
            return Ok(len);
        };
        if offset >= limit {
            if !self.signal_is_ignored(cx.kernel, LINUX_SIGXFSZ) {
                self.mark_signal_pending(cx.kernel, Self::ctx_tid(cx), LINUX_SIGXFSZ);
            }
            return Err(LINUX_EFBIG);
        }
        Ok(len.min((limit - offset) as usize))
    }

    fn write_host_file<M: CurrentMmMemory>(
        &self,
        mut writer: HostFileWriter<'_, '_, M>,
        source: WriteSource<'_>,
        description: &crate::kernel::FileDescription,
        open: &mut FileDescriptionWriteGuard<'_>,
        nonblocking: bool,
    ) -> Result<DispatchOutcome, DispatchError> {
        let (out, punch_result) = {
            let Some(host_io) = HostFileIo::from_read(open) else {
                return Ok(DispatchOutcome::errno(LINUX_EBADF));
            };
            if !host_io.is_writable() {
                return Ok(DispatchOutcome::errno(LINUX_EBADF));
            }
            let is_append = LinuxOpenFlags::from_bits_truncate(description.common().status_flags())
                .contains(LinuxOpenFlags::APPEND);
            let file_limit = match &writer {
                HostFileWriter::Task { .. } => self.fsize_soft_limit(),
                // The writer's own limit is unlimited (`CarrierWrite`).
                HostFileWriter::Carrier(_) => None,
            };
            // The host write itself goes through the size door inside
            // `write_host_pipe` (the registry is a leaf, #2975 r36).
            let offset_may_be_nonzero = host_io.offset_may_be_nonzero();
            let pos = if is_append {
                unsafe { libc::lseek(host_io.raw(), 0, libc::SEEK_END) }
            } else if offset_may_be_nonzero || file_limit.is_some() {
                #[cfg(feature = "conformance-metrics")]
                if let HostFileWriter::Task { cx, .. } = &writer
                    && let Some(scope) = cx.kernel.kernel().work_scope()
                {
                    let _ = scope.add(
                        carrick_observability::work_meter::WorkMetric::HostWritePositionQueries,
                        1,
                    );
                }
                unsafe { libc::lseek(host_io.raw(), 0, libc::SEEK_CUR) }
            } else {
                0
            };
            let write_offset = (pos >= 0).then_some(pos as u64);
            let old_len = if !is_append && offset_may_be_nonzero && pos > 0 {
                let mut st: libc::stat = unsafe { core::mem::zeroed() };
                if unsafe { libc::fstat(host_io.raw(), &mut st) } == 0
                    && (pos as u64) > st.st_size as u64
                {
                    Some((st.st_size as u64, pos as u64))
                } else {
                    None
                }
            } else {
                None
            };
            let write_len = match (&writer, file_limit) {
                (HostFileWriter::Task { cx, .. }, Some(_)) if pos >= 0 => {
                    match self.fsize_write_len(cx, pos as u64, source.len()) {
                        Ok(len) => len.min(source.len()),
                        Err(errno) => return Ok(DispatchOutcome::errno(errno)),
                    }
                }
                _ => source.len(),
            };
            let raw_fd = host_io.raw();
            host_io.record_sequential_io();
            let (tid, authority, host_wait_runner): (
                _,
                crate::dispatch::io_pipe::HostPipeAuthority,
                _,
            ) = match &mut writer {
                HostFileWriter::Task {
                    cx,
                    tid,
                    slot_authority,
                } => {
                    let Some(slot) = *slot_authority else {
                        return Ok(DispatchOutcome::errno(LINUX_EBADF));
                    };
                    (*tid, slot.into(), self.host_wait_runner_for_ctx(cx))
                }
                // A regular-file write never parks; a would-block outcome
                // reaches the venue as an unserved wait.
                HostFileWriter::Carrier(_) => (
                    crate::thread::ThreadId::NONE,
                    WaitFdAuthority::internal(InternalWaitKind::HostReadiness).into(),
                    None,
                ),
            };
            let host_wait_ref = host_wait_runner
                .as_ref()
                .map(|runner| runner as &dyn HostWaitRunner);
            let target: HostPipeWriteTarget<'_> = HostPipeWriteTarget::new(
                raw_fd,
                None,
                nonblocking,
                HostWriteKind::RegularFile,
                tid,
                authority,
                self.cross.host_signal(),
            )
            .with_host_wait(host_wait_ref);
            let out = match source {
                WriteSource::Staged(bytes) => write_host_pipe(&bytes[..write_len], target)?,
                WriteSource::Guest(read) => write_host_pipe_guest(read, write_len, target)?,
            };
            let mut punch = Ok(());
            if let DispatchOutcome::Returned { value } = out
                && value > 0
            {
                if self.fs.rootfs_vfs.dentry_cache.has_cached_inodes()
                    && let Some(identity) = host_io.inode_identity()
                {
                    self.fs.rootfs_vfs.notify_inode_changed("", Some(identity));
                }
                punch = if let Some((old_len, pos)) = old_len {
                    punch_unwritten_host_blocks(raw_fd, old_len, pos)
                } else {
                    Ok(())
                };
                if let Some(write_offset) = write_offset {
                    self.fs.record_host_sparse_write(
                        host_io.host_fd_ref(),
                        write_offset,
                        value as usize,
                    );
                }
                // A carrier write is admitted only with no watchers.
                if let HostFileWriter::Task { cx, .. } = &writer {
                    self.notify_host_file_write_result(cx.kernel, host_io.open_path(), &out);
                }
            }
            (out, punch)
        };
        punch_result?;
        Ok(out)
    }

    /// `read(2)` on one open description, shared by the syscall handler and
    /// the native host-file venue. `task` carries a guest task's syscall
    /// state; `None` is the venue's carrier record buffer, which reads only
    /// the regular files and directories the venue opens.
    pub(in crate::dispatch) fn read_description<M: CurrentMmMemory>(
        &self,
        memory: &mut M,
        description: &Arc<crate::kernel::FileDescription>,
        address: u64,
        length: usize,
        nonblocking: bool,
        task: Option<TaskRead<'_>>,
    ) -> Result<DispatchOutcome, DispatchError> {
        let length = length.min(crate::dispatch::MAX_RW_COUNT);
        let Some(mut open) = crate::kernel::FileDescription::write_for_io(description) else {
            return Ok(DispatchOutcome::errno(LINUX_EBADF));
        };
        // read() on a regular file opened write-only (O_WRONLY) → EBADF
        // (open09/creat01 read a creat()'d write-only fd). Only regular-file
        // descriptions carry O_ACCMODE semantics; pipes/sockets/eventfds and
        // the like have their own readability rules handled per-branch.
        if matches!(
            &*open,
            OpenDescription::File { .. }
                | OpenDescription::SyntheticFile { .. }
                | OpenDescription::InMemoryFile { .. }
                | OpenDescription::HostFile { .. }
        ) && description.common().status_flags() & LINUX_O_ACCMODE == LINUX_O_WRONLY
        {
            return Ok(DispatchOutcome::errno(LINUX_EBADF));
        }
        let context = task.as_ref().map(|task| task.kernel);
        let streamed = match &mut *open {
            OpenDescription::File {
                contents, offset, ..
            } => Some(read_from_repeatable_at(
                context,
                memory,
                address,
                length,
                offset,
                |at, bytes| contents.read_at(at as u64, bytes),
            )?),
            OpenDescription::InMemoryFile {
                contents, offset, ..
            } => {
                let data = contents.read();
                Some(read_from_repeatable_at(
                    context,
                    memory,
                    address,
                    length,
                    offset,
                    |at, bytes| {
                        let source = data.read_range(at, bytes.len());
                        bytes[..source.len()].copy_from_slice(&source);
                        Ok(source.len())
                    },
                )?)
            }
            _ => None,
        };
        if let Some((copied, refusal)) = streamed {
            return Ok(refusal.unwrap_or_else(|| DispatchOutcome::returned_len_or_errno(copied)));
        }
        // The native venue's carrier buffer reads only the regular files,
        // directories and synthetic devices that venue opens; every other
        // kind is a task's.
        let Some(task) = task else {
            return match &mut *open {
                OpenDescription::SyntheticDevice { kind, .. } => {
                    read_synthetic_device(None, memory, kind, address, length)
                }
                // A mount-served blob the venue opened (`/etc/resolv.conf`,
                // `/etc/services`, #2418). A `ProcAddressSpace` description
                // reads the caller's address space, which only a task has:
                // it falls to the refusal below.
                OpenDescription::SyntheticFile {
                    contents,
                    offset,
                    origin:
                        origin @ (carrick_vfs::SyntheticOrigin::Blob
                        | carrick_vfs::SyntheticOrigin::ProcSyscall { .. }),
                    ..
                } => {
                    if let carrick_vfs::SyntheticOrigin::ProcSyscall {
                        read_errno: Some(errno),
                        ..
                    } = *origin
                    {
                        return Ok(DispatchOutcome::errno(errno));
                    }
                    let remaining: &[u8] = contents.get(*offset..).unwrap_or(&[]);
                    let read_len = remaining.len().min(length);
                    let outcome = deliver_read(memory, address, read_len, &remaining[..read_len])?;
                    *offset += read_len;
                    Ok(outcome)
                }
                OpenDescription::HostFile { .. } => read_host_file_sequential(
                    &mut open,
                    None,
                    memory,
                    address,
                    length,
                    nonblocking,
                    WaitFdAuthority::internal(InternalWaitKind::HostReadiness).into(),
                    None,
                    None,
                ),
                OpenDescription::Directory { .. } => Ok(DispatchOutcome::errno(LINUX_EISDIR)),
                OpenDescription::Closed { .. } => Ok(DispatchOutcome::errno(LINUX_EBADF)),
                _ => Err(DispatchError::MemoryPreparation(
                    "a carrier buffer read reached a task-only description".into(),
                )),
            };
        };
        let (read_len, bytes) = match &mut *open {
            OpenDescription::Closed { .. } => {
                return Ok(DispatchOutcome::errno(LINUX_EBADF));
            }
            OpenDescription::File { .. } | OpenDescription::InMemoryFile { .. } => unreachable!(),
            OpenDescription::SyntheticFile {
                path,
                contents,
                offset,
                origin,
                ..
            } => {
                if let carrick_vfs::SyntheticOrigin::ProcSyscall {
                    read_errno: Some(errno),
                    ..
                } = *origin
                {
                    drop(open);
                    return Ok(DispatchOutcome::errno(errno));
                }
                // `/proc/<pid>/mem` for the guest's own process is a synthetic
                // file whose reads translate the file offset as a GUEST VIRTUAL
                // ADDRESS and return that process's memory there (debuggers +
                // LTP read their own mappings this way). An unmapped VA is EIO,
                // like Linux. Every OTHER synthetic file serves its precomputed
                // byte blob.
                //
                // `memory` is the CALLER's address space, so the predicate
                // must reject a peer's pid — otherwise this arm answers
                // `/proc/<peer>/mem` with the reader's own bytes. The open
                // side refuses a peer first; this is the second gate on the
                // same invariant, kept because the two are reached
                // independently (an fd can outlive the check that made it).
                let self_pid =
                    crate::vfs::proc::self_linux_pid(self.synthetic_proc_identity(task.kernel));
                if crate::vfs::proc::is_proc_self_mem_path(path, self_pid) {
                    let va = *offset as u64;
                    // Secret memory (memfd_secret mappings) is invisible
                    // to the kernel's view of the process: a read that
                    // touches a live secretmem mapping fails EIO
                    // (memfdsecret probe `procmem_hidden`).
                    if length > 0 && self.range_touches_secretmem(va, length as u64) {
                        drop(open);
                        return Ok(DispatchOutcome::errno(carrick_abi::LINUX_EIO));
                    }
                    match memory.read_bytes(va, length) {
                        Ok(bytes) => {
                            let read_len = bytes.len();
                            *offset += read_len;
                            (read_len, bytes)
                        }
                        Err(_) => {
                            drop(open);
                            return Ok(DispatchOutcome::errno(carrick_abi::LINUX_EIO));
                        }
                    }
                } else if crate::vfs::proc::is_proc_self_pagemap_path(path, self_pid) {
                    let present = (1u64 << 63).to_le_bytes();
                    let (copied, refusal) = read_from_repeatable_at(
                        Some(task.kernel),
                        memory,
                        address,
                        length.min(usize::MAX - *offset),
                        offset,
                        |at, bytes| {
                            for (i, byte) in bytes.iter_mut().enumerate() {
                                *byte = present[(at + i) % present.len()];
                            }
                            Ok(bytes.len())
                        },
                    )?;
                    return Ok(
                        refusal.unwrap_or_else(|| DispatchOutcome::returned_len_or_errno(copied))
                    );
                } else {
                    let remaining: &[u8] = contents.get(*offset..).unwrap_or(&[]);
                    let read_len = remaining.len().min(length);
                    let bytes = remaining[..read_len].to_vec();
                    *offset += read_len;
                    (read_len, bytes)
                }
            }
            OpenDescription::SyntheticDevice { kind, .. } => {
                return read_synthetic_device(Some(task.kernel), memory, kind, address, length);
            }
            OpenDescription::ProcExecutable {
                executable, offset, ..
            } => {
                let bytes = retained_executable_bytes(executable, *offset, length)?;
                let read_len = bytes.len();
                *offset += read_len;
                (read_len, bytes)
            }
            OpenDescription::VirtualConsole { .. } => (0, Vec::new()),
            OpenDescription::EventFd { state, .. } => {
                let state = Arc::clone(state);
                let nonblocking =
                    LinuxOpenFlags::from_bits_truncate(description.common().status_flags())
                        .contains(LinuxOpenFlags::NONBLOCK);
                drop(open);
                return Ok(read_eventfd(
                    memory,
                    address,
                    length,
                    &state,
                    nonblocking,
                    WaitFdAuthority::logical(task.slot_authority),
                ));
            }
            OpenDescription::TimerFd { state, .. } => {
                let state = Arc::clone(state);
                let nonblocking = description.common().status_flags() & LINUX_TFD_NONBLOCK != 0;
                drop(open);
                // Authenticate the slot captured before classification and
                // retain its exact description while the table read guard
                // prevents a close/reuse from racing this admission.
                let Some(lease) = task.files.retain_slot_lease(task.slot_authority) else {
                    return Ok(DispatchOutcome::errno(LINUX_EBADF));
                };
                return Ok(
                    match super::super::begin_timerfd_read(
                        task.kernel,
                        memory,
                        address,
                        length,
                        state,
                        lease,
                        nonblocking,
                    ) {
                        super::super::TimerFdReadStep::Done(outcome) => outcome,
                        super::super::TimerFdReadStep::Wait(read) => {
                            DispatchOutcome::BlockingTimerFdRead(read)
                        }
                    },
                );
            }
            OpenDescription::Inotify { state, .. } => {
                let state = Arc::clone(state);
                let nonblocking = description.common().status_flags() & LINUX_O_NONBLOCK != 0;
                drop(open);
                // Drain queued inotify_event records into the guest buffer.
                // used non-blocking + epoll; a true blocking wait on the
                // backing readiness poll fd parks via would_block_outcome.
                return Ok(match state.read_records(length) {
                    Ok(bytes) if bytes.is_empty() => super::would_block_outcome(
                        state.poll_fd(),
                        libc::POLLIN,
                        nonblocking,
                        None,
                        WaitFdAuthority::logical(task.slot_authority),
                    ),
                    Ok(bytes) => {
                        if memory.write_bytes(address, &bytes).is_err() {
                            DispatchOutcome::errno(LINUX_EFAULT)
                        } else {
                            DispatchOutcome::returned_len_or_errno(bytes.len())
                        }
                    }
                    Err(errno) => DispatchOutcome::errno(errno),
                });
            }
            OpenDescription::Fanotify { group, .. } => {
                let group = Arc::clone(group);
                // Linux mirrors FAN_NONBLOCK into status_flags at init, and F_SETFL
                // mutates status_flags; status_flags is authoritative for nonblocking.
                let _ = group.init_nonblocking();
                let nonblocking = description.common().status_flags() & LINUX_O_NONBLOCK != 0;
                drop(open);
                return notify::read_fanotify(
                    self,
                    notify::ReadFanotifyRequest {
                        context: task.kernel,
                        registry: task.registry,
                        reporter: task.reporter,
                        memory,
                        address,
                        length,
                        group: &group,
                        nonblocking,
                        guest_fd: task.fd.0,
                    },
                );
            }
            OpenDescription::PipeReader { pipe, .. } => {
                let pipe = Arc::clone(pipe);
                let flags = description.common().status_flags();
                drop(open);
                let Some(lease) = task.read_lease else {
                    return Ok(DispatchOutcome::errno(LINUX_EBADF));
                };
                let wait_authority = WaitFdAuthority::logical(task.slot_authority);
                let outcome = read_pipe(
                    task.kernel,
                    memory,
                    address,
                    length,
                    &pipe,
                    flags,
                    wait_authority,
                );
                return Ok(match outcome {
                    DispatchOutcome::WaitOnFds {
                        fds,
                        timeout,
                        sig_mask,
                        completion,
                    } => DispatchOutcome::WaitOnFds {
                        fds: fds.with_description_lease(lease),
                        timeout,
                        sig_mask,
                        completion,
                    },
                    outcome => outcome,
                });
            }
            OpenDescription::HostPipe {
                host_fd,
                is_read_end,
                pty,
                bidirectional,
                ..
            } => {
                // pty ends and O_RDWR FIFOs are bidirectional; only real
                // one-way pipe ends are gated by is_read_end.
                if !*is_read_end && pty.is_none() && !*bidirectional {
                    return Ok(DispatchOutcome::errno(LINUX_EBADF));
                }
                let host_fd_raw = host_fd.raw();
                let host_fd_owner = host_fd.clone();
                let pty_role = *pty;
                drop(open);
                let staged = self.take_staged_splice_pipe_bytes(task.fd.0, length)?;
                if !staged.is_empty() {
                    if memory.write_bytes(address, &staged).is_err() {
                        self.restore_splice_pipe_bytes(task.fd.0, &staged);
                        return Ok(DispatchOutcome::errno(LINUX_EFAULT));
                    }
                    return Ok(DispatchOutcome::returned_len_or_errno(staged.len()));
                }
                let outcome = read_host_pipe(
                    task.kernel,
                    memory,
                    address,
                    length,
                    HostPipeReadTarget::new(
                        host_fd_raw,
                        Some(host_fd_owner),
                        nonblocking,
                        task.slot_authority,
                    )
                    .with_host_wait(task.host_wait)
                    .with_completion_binding(task.completion_binding),
                )?;
                // Darwin reports EOF when the last pty slave closes;
                // Linux's master read contract is EIO after any rescued
                // tail has drained. Keep ordinary pipes and slave EOFs
                // untouched.
                return Ok(match (pty_role, outcome) {
                    (
                        Some(crate::vfs::PtyRole {
                            is_master: true, ..
                        }),
                        DispatchOutcome::Returned { value: 0 },
                    ) => DispatchOutcome::errno(LINUX_EIO),
                    (_, outcome) => outcome,
                });
            }
            OpenDescription::Directory { .. } => {
                return Ok(DispatchOutcome::errno(LINUX_EISDIR));
            }
            OpenDescription::SignalFd { mask, .. } => {
                let mask = *mask;
                drop(open);
                // Drain pending signals matching the fd's mask into
                // signalfd_siginfo records (empty → EAGAIN, like inotify).
                return Ok(self.read_signalfd(
                    task.kernel,
                    memory,
                    address,
                    length,
                    mask,
                    task.tid,
                ));
            }
            OpenDescription::PerfEvent { state, .. } => {
                let state = Arc::clone(state);
                drop(open);
                // Report the counter in the attr.read_format layout; a
                // short buffer is ENOSPC. Reads never drain the value.
                return Ok(self.read_perf_event(task.kernel, memory, address, length, &state));
            }
            // read() on an fs context (the kernel's fsconfig error-log
            // channel) is unimplemented — EINVAL, documented in
            // `dispatch/mount_api.rs`.
            OpenDescription::FsContext { .. } => {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            }
            OpenDescription::PipeWriter { .. } => {
                return Ok(DispatchOutcome::errno(LINUX_EBADF));
            }
            OpenDescription::Epoll { .. }
            | OpenDescription::Pidfd { .. }
            | OpenDescription::Mqueue { .. }
            | OpenDescription::BpfMap { .. }
            | OpenDescription::BpfProg { .. } => {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            }
            OpenDescription::HostSocket { host_fd, type_, .. } => {
                let is_stream = *type_ == carrick_abi::LINUX_SOCK_STREAM;
                let flows = description.common().socket_flows();
                let host_fd_raw = host_fd.raw();
                let host_fd_owner = host_fd.clone();
                drop(open);
                let res = read_host_pipe(
                    task.kernel,
                    memory,
                    address,
                    length,
                    HostPipeReadTarget::new(
                        host_fd_raw,
                        Some(host_fd_owner),
                        nonblocking,
                        task.slot_authority,
                    )
                    .with_socket_flow(flows.as_ref().map(|f| &f.inbound), is_stream)
                    .with_host_wait(task.host_wait)
                    .with_completion_binding(task.completion_binding),
                )?;
                return Ok(res);
            }
            OpenDescription::InMemorySocket { socket, .. } => {
                let socket = Arc::clone(socket);
                drop(open);
                let mut buf = vec![0u8; length];
                match socket.recv_stream(&mut buf, 0) {
                    Ok((read_len, _)) => {
                        if read_len > 0 {
                            if memory.write_bytes(address, &buf[..read_len]).is_err() {
                                return Ok(DispatchOutcome::errno(LINUX_EFAULT));
                            }
                            return Ok(DispatchOutcome::returned_len_or_errno(read_len));
                        } else {
                            return Ok(DispatchOutcome::Returned { value: 0 });
                        }
                    }
                    Err(LINUX_EAGAIN) => {
                        if nonblocking {
                            return Ok(DispatchOutcome::errno(LINUX_EAGAIN));
                        }
                        return Ok(crate::dispatch::net::wait_in_memory_slot(
                            &self.captured_file_table(),
                            task.fd.0,
                            libc::POLLIN,
                            socket.get_rcvtimeo(),
                        ));
                    }
                    Err(errno) => return Ok(DispatchOutcome::errno(errno)),
                }
            }
            // Netlink: drain whatever a prior dump request queued. A bare
            // read(2) is rare on netlink sockets (recvmsg is the norm), but
            // model it as draining the synthetic response so it doesn't
            // wedge a caller.
            OpenDescription::Netlink { recv_queue, .. } => {
                return Ok(net::drain_netlink_queue(
                    memory, address, length, recv_queue,
                ));
            }
            OpenDescription::Packet { socket, .. } => {
                let socket = Arc::clone(socket);
                drop(open);
                return Ok(socket.recvfrom(memory, address, length, 0, 0, 0));
            }
            // Real host file: libc::read advances the kernel offset
            // (shared across fork). read_host_pipe is just a
            // memory-into-guest read(2) wrapper.
            OpenDescription::HostFile { .. } => {
                return read_host_file_sequential(
                    &mut open,
                    Some(task.kernel),
                    memory,
                    address,
                    length,
                    nonblocking,
                    task.slot_authority.into(),
                    task.host_wait,
                    task.completion_binding,
                );
            }
        };
        drop(open);
        deliver_read(memory, address, read_len, &bytes)
    }

    /// `pread64(2)` on one open description, shared by the syscall handler
    /// and the native host-file venue. `slot_authority` names the caller's
    /// wait authority for a host file read (asked only for one).
    #[allow(clippy::too_many_arguments)]
    pub(in crate::dispatch) fn pread_description<M: CurrentMmMemory>(
        &self,
        caller: super::IoCaller<'_>,
        memory: &mut M,
        description: &Arc<crate::kernel::FileDescription>,
        buffer: u64,
        length: usize,
        offset: usize,
        slot_authority: &dyn Fn() -> Option<WaitFdAuthority>,
        host_wait: Option<&dyn HostWaitRunner>,
    ) -> Result<DispatchOutcome, DispatchError> {
        self.pread_description_with_binding(
            caller,
            memory,
            description,
            buffer,
            length,
            offset,
            slot_authority,
            host_wait,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::dispatch) fn pread_description_with_binding<M: CurrentMmMemory>(
        &self,
        caller: super::IoCaller<'_>,
        memory: &mut M,
        description: &Arc<crate::kernel::FileDescription>,
        buffer: u64,
        length: usize,
        offset: usize,
        slot_authority: &dyn Fn() -> Option<WaitFdAuthority>,
        host_wait: Option<&dyn HostWaitRunner>,
        completion_binding: Option<&crate::kernel::continuation::output::ExactCompletionBinding>,
    ) -> Result<DispatchOutcome, DispatchError> {
        let length = length.min(crate::dispatch::MAX_RW_COUNT);
        let Some(open) = crate::kernel::FileDescription::read_for_io(description) else {
            return Ok(DispatchOutcome::errno(LINUX_EBADF));
        };
        // pread reads the fd, so a regular file descriptor not open for reading
        // (O_WRONLY) is EBADF (pread02 "not open for reading" case), exactly
        // as the kernel rejects it before touching the data. Non-seekable
        // descriptions (pipes, sockets, FIFOs) return ESPIPE on positional read.
        if matches!(&*open, OpenDescription::HostFile { .. })
            && description.common().status_flags() & LINUX_O_ACCMODE == LINUX_O_WRONLY
        {
            return Ok(DispatchOutcome::errno(LINUX_EBADF));
        }
        // Real host file: positional read via libc::pread (doesn't
        // disturb the shared kernel offset).
        if let Some(host_io) = HostFileIo::from_read(&open) {
            let length = bounded_staging_len(GuestLen(length));
            let host_fd_raw = host_io.raw();
            let target = HostPipeReadTarget::new(
                host_fd_raw,
                None,
                false,
                slot_authority().ok_or(LINUX_EBADF)?,
            )
            .with_host_wait(host_wait)
            .with_completion_binding(completion_binding);
            let outcome = match caller.task() {
                Some(kernel) => {
                    read_host_pipe_at(kernel, memory, buffer, length, offset as i64, target)?
                }
                None => crate::dispatch::io_pipe::read_host_pipe_unowned(
                    memory,
                    buffer,
                    length,
                    target.with_offset(offset as i64),
                )?,
            };
            drop(open);
            return Ok(outcome);
        }
        let streamed = match &*open {
            OpenDescription::File { contents, .. } => Some(read_from_repeatable_at(
                caller.task(),
                memory,
                buffer,
                length,
                &mut { offset },
                |at, bytes| contents.read_at(at as u64, bytes),
            )?),
            OpenDescription::InMemoryFile { contents, .. } => {
                let data = contents.read();
                Some(read_from_repeatable_at(
                    caller.task(),
                    memory,
                    buffer,
                    length,
                    &mut { offset },
                    |at, bytes| {
                        let source = data.read_range(at, bytes.len());
                        bytes[..source.len()].copy_from_slice(&source);
                        Ok(source.len())
                    },
                )?)
            }
            _ => None,
        };
        if let Some((copied, refusal)) = streamed {
            return Ok(refusal.unwrap_or_else(|| DispatchOutcome::returned_len_or_errno(copied)));
        }
        let bytes = match &*open {
            OpenDescription::Closed { .. } => {
                return Ok(DispatchOutcome::errno(LINUX_EBADF));
            }
            OpenDescription::File { .. } | OpenDescription::InMemoryFile { .. } => unreachable!(),
            OpenDescription::SyntheticFile {
                contents, origin, ..
            } => {
                if let carrick_vfs::SyntheticOrigin::ProcSyscall {
                    read_errno: Some(errno),
                    ..
                } = *origin
                {
                    return Ok(DispatchOutcome::errno(errno));
                }
                contents
                    .get(offset..)
                    .unwrap_or_default()
                    .iter()
                    .take(length)
                    .copied()
                    .collect()
            }
            OpenDescription::ProcExecutable { executable, .. } => {
                retained_executable_bytes(executable, offset, length)?
            }
            OpenDescription::SyntheticDevice { kind, .. } => {
                return read_synthetic_device(caller.task(), memory, kind, buffer, length);
            }
            OpenDescription::HostFile { .. } => {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            }
            OpenDescription::Directory { .. } => {
                return Ok(DispatchOutcome::errno(LINUX_EISDIR));
            }
            OpenDescription::PipeReader { .. }
            | OpenDescription::PipeWriter { .. }
            | OpenDescription::HostPipe { .. }
            | OpenDescription::EventFd { .. }
            | OpenDescription::TimerFd { .. }
            | OpenDescription::Epoll { .. }
            | OpenDescription::Pidfd { .. }
            | OpenDescription::Inotify { .. }
            | OpenDescription::Fanotify { .. }
            | OpenDescription::HostSocket { .. }
            | OpenDescription::SignalFd { .. }
            | OpenDescription::PerfEvent { .. }
            | OpenDescription::FsContext { .. }
            | OpenDescription::Mqueue { .. }
            | OpenDescription::BpfMap { .. }
            | OpenDescription::BpfProg { .. }
            | OpenDescription::VirtualConsole { .. }
            | OpenDescription::Netlink { .. }
            | OpenDescription::InMemorySocket { .. }
            | OpenDescription::Packet { .. } => {
                // Positional read on a non-seekable fd (pipe/socket/anon) is
                // ESPIPE on Linux; a directory is EISDIR (above). pread02.
                return Ok(DispatchOutcome::errno(LINUX_ESPIPE));
            }
        };
        drop(open);
        let read_len = bytes.len();
        if read_len > 0 {
            memory.write_bytes(buffer, &bytes)?;
        }
        Ok(DispatchOutcome::returned_len_or_errno(read_len))
    }

    /// `lseek(2)` on one open description, shared by the syscall handler and
    /// the native host-file venue. `None` when the description is no longer
    /// open for I/O (the caller answers EBADF, or ESPIPE for live stdio).
    /// `visible_self` is the caller's own `/proc/self` pid, if it has one.
    pub(in crate::dispatch) fn lseek_description(
        &self,
        description: &Arc<crate::kernel::FileDescription>,
        offset: i64,
        whence: u64,
        visible_self: Option<u32>,
    ) -> Result<Option<DispatchOutcome>, DispatchError> {
        let Some(mut open) = crate::kernel::FileDescription::write_for_io(description) else {
            return Ok(None);
        };
        if matches!(&*open, OpenDescription::HostFile { .. }) {
            let Some(host_io) = HostFileIo::from_read(&open) else {
                return Ok(Some(DispatchOutcome::errno(LINUX_EBADF)));
            };
            let outcome = self.lseek_host_file(&host_io, offset, whence);
            return Ok(Some(outcome));
        }

        // A CHARACTER device (/dev/null, /dev/zero, /dev/full, /dev/random,
        // /dev/urandom) is backed by a host fd but lands here as a HostPipe
        // (the open path keeps devices as streams). Such devices ARE
        // seekable on Linux — lseek returns 0/the offset, never ESPIPE — and
        // Python's io.open("/dev/null","r+") requires seekable(). Delegate to
        // the host lseek when the backing fd is a char device; genuine
        // pipes/fifos (S_IFIFO) fall through to the ESPIPE branch below.
        if let OpenDescription::HostPipe { host_fd, .. } = &*open {
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(host_fd.raw(), &mut st) } == 0
                && (st.st_mode & libc::S_IFMT) == libc::S_IFCHR
            {
                let host_whence = match whence {
                    LINUX_SEEK_SET => libc::SEEK_SET,
                    LINUX_SEEK_CUR => libc::SEEK_CUR,
                    LINUX_SEEK_END => libc::SEEK_END,
                    _ => return Ok(Some(DispatchOutcome::errno(LINUX_EINVAL))),
                };
                let r = match (unsafe {
                    libc::lseek(host_fd.raw(), offset as libc::off_t, host_whence)
                })
                .host_syscall_errno()
                {
                    Ok(r) => r,
                    Err(errno) => return Ok(Some(DispatchOutcome::errno(errno))),
                };
                return Ok(Some(DispatchOutcome::returned_offset_or_errno(r)));
            }
        }

        // A directory lists lazily; a SEEK_END that needs the entry
        // count must take the listing first.
        if whence == LINUX_SEEK_END
            && let OpenDescription::Directory {
                listing,
                path,
                trusted_host_dir,
                ..
            } = &mut *open
            && matches!(listing, DirListing::Pending)
        {
            let is_self_fd = is_proc_self_fd_dir(path, visible_self);
            let is_self_fdinfo = is_proc_self_fdinfo_dir(path, visible_self);
            if is_self_fd || is_self_fdinfo {
                *listing = DirListing::Fixed(self.proc_self_fd_entries(path, is_self_fdinfo));
            } else {
                *listing = DirListing::Loaded(
                    self.list_directory_entries(path, trusted_host_dir.as_ref()),
                );
            }
        }

        let (current, end) = match &mut *open {
            OpenDescription::Closed { .. } => {
                return Ok(Some(DispatchOutcome::errno(LINUX_EBADF)));
            }
            OpenDescription::File {
                contents,
                offset: file_offset,
                ..
            } => {
                if whence == LINUX_SEEK_DATA || whence == LINUX_SEEK_HOLE {
                    match contents {
                        FileContents::HostBacked { fd, .. } => {
                            use std::os::fd::AsRawFd;
                            if offset < 0 {
                                return Ok(Some(DispatchOutcome::errno(LINUX_ENXIO)));
                            }
                            let kind = if whence == LINUX_SEEK_DATA {
                                carrick_portable::SparseSeek::Data
                            } else {
                                carrick_portable::SparseSeek::Hole
                            };
                            let r = match carrick_portable::lseek_sparse(
                                fd.as_raw_fd(),
                                offset as libc::off_t,
                                kind,
                            )
                            .host_syscall_errno()
                            {
                                Ok(r) => r,
                                Err(errno) => return Ok(Some(DispatchOutcome::errno(errno))),
                            };
                            *file_offset = r as usize;
                            return Ok(Some(DispatchOutcome::returned_offset_or_errno(r)));
                        }
                        FileContents::Dense(_) | FileContents::RootFsBacked(_) => {
                            if offset < 0 {
                                return Ok(Some(DispatchOutcome::errno(LINUX_ENXIO)));
                            }
                            let file_size = match contents.len() {
                                Ok(l) => l as usize,
                                Err(errno) => return Ok(Some(DispatchOutcome::errno(errno))),
                            };
                            if (offset as usize) >= file_size {
                                return Ok(Some(DispatchOutcome::errno(LINUX_ENXIO)));
                            }
                            let next = if whence == LINUX_SEEK_DATA {
                                offset
                            } else {
                                file_size as i64
                            };
                            *file_offset = next as usize;
                            return Ok(Some(DispatchOutcome::returned_offset_or_errno(next)));
                        }
                    }
                }
                let file_size = match contents.len() {
                    Ok(l) => l as i64,
                    Err(errno) => return Ok(Some(DispatchOutcome::errno(errno))),
                };
                (*file_offset as i64, file_size)
            }
            OpenDescription::SyntheticFile {
                contents,
                offset: file_offset,
                ..
            } => {
                if whence == LINUX_SEEK_DATA || whence == LINUX_SEEK_HOLE {
                    if offset < 0 {
                        return Ok(Some(DispatchOutcome::errno(LINUX_ENXIO)));
                    }
                    let file_size = contents.len();
                    if (offset as usize) >= file_size {
                        return Ok(Some(DispatchOutcome::errno(LINUX_ENXIO)));
                    }
                    let next = if whence == LINUX_SEEK_DATA {
                        offset
                    } else {
                        file_size as i64
                    };
                    *file_offset = next as usize;
                    return Ok(Some(DispatchOutcome::returned_offset_or_errno(next)));
                }
                (*file_offset as i64, contents.len() as i64)
            }
            OpenDescription::ProcExecutable {
                executable,
                offset: file_offset,
                ..
            } => {
                let file_size = executable.source().len().map_err(|error| {
                    error
                        .raw_os_error()
                        .map(crate::host_to_linux_errno)
                        .unwrap_or(LINUX_EIO)
                })?;
                if whence == LINUX_SEEK_DATA || whence == LINUX_SEEK_HOLE {
                    if offset < 0 || offset as usize >= file_size {
                        return Ok(Some(DispatchOutcome::errno(LINUX_ENXIO)));
                    }
                    let next = if whence == LINUX_SEEK_DATA {
                        offset
                    } else {
                        file_size as i64
                    };
                    *file_offset = next as usize;
                    return Ok(Some(DispatchOutcome::returned_offset_or_errno(next)));
                }
                (*file_offset as i64, file_size as i64)
            }
            OpenDescription::InMemoryFile {
                contents,
                offset: file_offset,
                ..
            } => {
                if whence == LINUX_SEEK_DATA || whence == LINUX_SEEK_HOLE {
                    if offset < 0 {
                        return Ok(Some(DispatchOutcome::errno(LINUX_ENXIO)));
                    }
                    let offset_usize = offset as usize;
                    let next = match whence {
                        LINUX_SEEK_DATA => contents.read().seek_data(offset_usize),
                        LINUX_SEEK_HOLE => contents.read().seek_hole(offset_usize),
                        _ => unreachable!(),
                    };
                    let Some(next) = next else {
                        return Ok(Some(DispatchOutcome::errno(LINUX_ENXIO)));
                    };
                    *file_offset = next;
                    return Ok(Some(DispatchOutcome::returned_offset_or_errno(next as i64)));
                }
                (*file_offset as i64, contents.read().len() as i64)
            }
            OpenDescription::Directory {
                listing, offset, ..
            } => {
                if whence == LINUX_SEEK_DATA || whence == LINUX_SEEK_HOLE {
                    return Ok(Some(DispatchOutcome::errno(LINUX_EINVAL)));
                }
                (
                    *offset as i64,
                    listing.entries().map_or(0, |entries| entries.len()) as i64,
                )
            }
            OpenDescription::SyntheticDevice { .. } => {
                return match whence {
                    LINUX_SEEK_SET | LINUX_SEEK_CUR | LINUX_SEEK_END => {
                        if offset < 0 {
                            Ok(Some(DispatchOutcome::errno(LINUX_EINVAL)))
                        } else {
                            Ok(Some(DispatchOutcome::Returned { value: 0 }))
                        }
                    }
                    _ => Ok(Some(DispatchOutcome::errno(LINUX_EINVAL))),
                };
            }
            // Linux returns ESPIPE for lseek on a pipe / socket / tty
            // (the kernel's POSIX answer for "unseekable stream") and
            // EINVAL only for nonsensical arg combinations. Returning
            // EINVAL here made dpkg-query's ftell() retry-loop spin
            // forever because POSIX says "EINVAL is recoverable" while
            // ESPIPE means "give up, it's a stream".
            OpenDescription::PipeReader { .. }
            | OpenDescription::PipeWriter { .. }
            | OpenDescription::HostPipe { .. }
            | OpenDescription::HostSocket { .. }
            | OpenDescription::InMemorySocket { .. }
            | OpenDescription::SignalFd { .. }
            // A perf event fd is an unseekable stream (verified ESPIPE
            // against the Docker oracle).
            | OpenDescription::PerfEvent { .. }
            | OpenDescription::FsContext { .. }
            | OpenDescription::Mqueue { .. }
            | OpenDescription::BpfMap { .. }
            | OpenDescription::BpfProg { .. }
            | OpenDescription::VirtualConsole { .. }
            | OpenDescription::Netlink { .. }
            | OpenDescription::Packet { .. } => {
                return Ok(Some(DispatchOutcome::errno(LINUX_ESPIPE)));
            }
            // HostFile is handled by the early libc::lseek above.
            OpenDescription::HostFile { .. } => {
                return Ok(Some(DispatchOutcome::errno(LINUX_EINVAL)));
            }
            OpenDescription::EventFd { .. }
            | OpenDescription::TimerFd { .. }
            | OpenDescription::Epoll { .. }
            | OpenDescription::Pidfd { .. }
            | OpenDescription::Inotify { .. }
            | OpenDescription::Fanotify { .. } => {
                return Ok(Some(DispatchOutcome::errno(LINUX_EINVAL)));
            }
        };
        let next = match whence {
            LINUX_SEEK_SET => offset,
            LINUX_SEEK_CUR => current.saturating_add(offset),
            LINUX_SEEK_END => end.saturating_add(offset),
            _ => {
                return Ok(Some(DispatchOutcome::errno(LINUX_EINVAL)));
            }
        };
        if next < 0 {
            return Ok(Some(DispatchOutcome::errno(LINUX_EINVAL)));
        }

        match &mut *open {
            OpenDescription::Closed { .. } => {
                return Ok(Some(DispatchOutcome::errno(LINUX_EBADF)));
            }
            OpenDescription::File { offset, .. }
            | OpenDescription::Directory { offset, .. }
            | OpenDescription::SyntheticFile { offset, .. }
            | OpenDescription::ProcExecutable { offset, .. }
            | OpenDescription::InMemoryFile { offset, .. } => *offset = next as usize,
            OpenDescription::HostFile { .. } => {
                return Ok(Some(DispatchOutcome::errno(LINUX_EINVAL)));
            }
            OpenDescription::EventFd { .. }
            | OpenDescription::TimerFd { .. }
            | OpenDescription::Epoll { .. }
            | OpenDescription::Pidfd { .. }
            | OpenDescription::Inotify { .. }
            | OpenDescription::Fanotify { .. }
            | OpenDescription::PipeReader { .. }
            | OpenDescription::PipeWriter { .. }
            | OpenDescription::HostPipe { .. }
            | OpenDescription::HostSocket { .. }
            | OpenDescription::InMemorySocket { .. }
            | OpenDescription::SignalFd { .. }
            | OpenDescription::SyntheticDevice { .. }
            | OpenDescription::VirtualConsole { .. }
            | OpenDescription::PerfEvent { .. }
            | OpenDescription::FsContext { .. }
            | OpenDescription::Mqueue { .. }
            | OpenDescription::BpfMap { .. }
            | OpenDescription::BpfProg { .. }
            | OpenDescription::Netlink { .. }
            | OpenDescription::Packet { .. } => {}
        }
        // A rewind drops a read-time snapshot so the next getdents64
        // lists a FRESH view (Linux re-reads the directory after
        // rewinddir). A synthetic mount's fixed listing replays.
        if next == 0
            && let OpenDescription::Directory { listing, path, .. } = &mut *open
            && (matches!(listing, DirListing::Loaded(_))
                || is_proc_self_fd_dir(path, visible_self)
                || is_proc_self_fdinfo_dir(path, visible_self))
        {
            *listing = DirListing::Pending;
        }
        drop(open);
        Ok(Some(DispatchOutcome::returned_offset_or_errno(next)))
    }

    pub(in crate::dispatch) fn lseek_host_file(
        &self,
        host_io: &HostFileIo<'_>,
        offset: i64,
        whence: u64,
    ) -> DispatchOutcome {
        if (whence == LINUX_SEEK_DATA || whence == LINUX_SEEK_HOLE) && offset >= 0 {
            if let Some(next) = self.fs.seek_host_sparse_extents(
                host_io.raw(),
                offset as u64,
                whence == LINUX_SEEK_DATA,
            ) {
                return match next {
                    Some(next) => {
                        let positioned = unsafe {
                            libc::lseek(host_io.raw(), next as libc::off_t, libc::SEEK_SET)
                        };
                        match positioned.host_syscall_errno() {
                            Ok(positioned) => {
                                host_io.record_absolute_offset(positioned);
                                DispatchOutcome::returned_offset_or_errno(positioned)
                            }
                            Err(errno) => DispatchOutcome::errno(errno),
                        }
                    }
                    None => DispatchOutcome::errno(LINUX_ENXIO),
                };
            }
        }
        let sparse = match whence {
            LINUX_SEEK_DATA => Some(carrick_portable::SparseSeek::Data),
            LINUX_SEEK_HOLE => Some(carrick_portable::SparseSeek::Hole),
            _ => None,
        };
        if sparse.is_some() && offset < 0 {
            return DispatchOutcome::errno(LINUX_ENXIO);
        }
        let positioned = if let Some(kind) = sparse {
            carrick_portable::lseek_sparse(host_io.raw(), offset as libc::off_t, kind)
        } else {
            let host_whence = match whence {
                LINUX_SEEK_SET => libc::SEEK_SET,
                LINUX_SEEK_CUR => libc::SEEK_CUR,
                LINUX_SEEK_END => libc::SEEK_END,
                _ => return DispatchOutcome::errno(LINUX_EINVAL),
            };
            unsafe { libc::lseek(host_io.raw(), offset as libc::off_t, host_whence) }
        };
        match positioned.host_syscall_errno() {
            Ok(positioned) => {
                host_io.record_absolute_offset(positioned);
                DispatchOutcome::returned_offset_or_errno(positioned)
            }
            Err(errno) => DispatchOutcome::errno(errno),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn write<M: CurrentMmMemory>(
        &self,
        cx: &mut SyscallCtx<'_, M>,
        fd: i32,
        length: usize,
        tid: crate::thread::ThreadId,
        open_file: Option<OpenFile>,
        slot_authority: Option<crate::kernel::objects::FileSlotAuthority>,
        direct: Option<carrick_guest_mem::HostRead>,
        zero_copy_host_file: bool,
        bytes: &[u8],
        retained_io_lease: Option<crate::kernel::objects::FileDescriptionFdLease>,
        stdio_was_closed: bool,
    ) -> Result<DispatchOutcome, DispatchError> {
        let this = self;
        let nonblocking = open_file.as_ref().is_some_and(|of| {
            LinuxOpenFlags::from_bits_truncate(of.description.common().status_flags())
                .contains(LinuxOpenFlags::NONBLOCK)
        });

        #[cfg(feature = "trace-io")]
        if !bytes.is_empty() {
            let has = open_file.is_some();
            eprintln!(
                "[WRDBG] guest_fd={fd} in_table={has} n={} bytes={:02x?}",
                bytes.len(),
                &bytes[..bytes.len().min(48)]
            );
        }

        // Check open_files FIRST: dup3 may have redirected fd 1/2 to
        // a pipe, an eventfd, or some other resource. Only after we've
        // confirmed there's no open description do we fall back to the
        // dispatcher's built-in stdout/stderr buffers.
        if let Some(open_file) = open_file {
            if cx.can_host_wait() {
                super::resources::stage_io_rearm(
                    cx.kernel,
                    crate::dispatch::net::IoRearm::write(Some(Arc::clone(&open_file.description))),
                )?;
            }
            let Some(io_lease) =
                retained_io_lease.or_else(|| open_file.description.retain_fd_lease())
            else {
                return Ok(DispatchOutcome::errno(LINUX_EBADF));
            };
            let source = match (&direct, zero_copy_host_file) {
                (Some(read), true) => WriteSource::Guest(read),
                _ => WriteSource::Staged(bytes),
            };
            let materialized_desc = Arc::clone(&open_file.description);
            let _materialized_resize = this.lock_materialized_file_write(&materialized_desc);
            let (mut open, io_lease) = match this.begin_description_write(
                HostFileWriter::Task {
                    cx: &mut *cx,
                    tid,
                    slot_authority,
                },
                &open_file.description,
                io_lease,
                source,
                nonblocking,
            )? {
                DescriptionWrite::Done(outcome) => return Ok(outcome),
                DescriptionWrite::Other(open, io_lease) => (open, io_lease),
            };
            // The description stopped being a host file after the
            // zero-copy decision: stage the payload privately now.
            let late_buf;
            let bytes: &[u8] = match (&direct, zero_copy_host_file) {
                (Some(read), true) => {
                    let mut staged = vec![0_u8; length];
                    read.copy_into(&mut staged);
                    late_buf = staged;
                    &late_buf
                }
                _ => bytes,
            };
            // Take an inner scope so the borrow on the description ends
            // before we touch this.fs.rootfs_vfs.overlay (writable File path below).
            let outcome: DispatchOutcome;
            let writeback: Option<FileWriteback>;
            let modified_path;
            {
                modified_path = this.file_write_notification_path(&open, length);
                match &mut *open {
                    OpenDescription::SyntheticDevice { kind, .. } => {
                        return Ok(synthetic_device_write(kind, bytes.len()));
                    }
                    OpenDescription::VirtualConsole { console, .. } => {
                        console.write(bytes);
                        return Ok(DispatchOutcome::returned_len_or_errno(bytes.len()));
                    }
                    OpenDescription::EventFd { state, .. } => {
                        let outcome = write_eventfd(this, bytes, state);
                        if !nonblocking
                            && matches!(
                                outcome,
                                DispatchOutcome::Errno {
                                    errno: LINUX_EAGAIN
                                }
                            )
                        {
                            let Ok(value) = LinuxEventfdValue::read_from_bytes(bytes) else {
                                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
                            };
                            return Ok(DispatchOutcome::BlockingWrite(BlockingWrite::eventfd(
                                Arc::clone(state),
                                io_lease,
                                value.value,
                                tid,
                            )));
                        }
                        return Ok(outcome);
                    }
                    OpenDescription::PipeWriter { pipe, .. } => {
                        let pipe = Arc::clone(pipe);
                        let flags = open_file.description.common().status_flags();
                        drop(open);
                        let Some(wait_authority) = slot_authority.map(WaitFdAuthority::logical)
                        else {
                            return Ok(DispatchOutcome::errno(LINUX_EBADF));
                        };
                        let outcome = write_pipe(
                            bytes,
                            &pipe,
                            flags,
                            PipeWriteOperation {
                                writer_lease: io_lease,
                                tid,
                                authority: wait_authority,
                                is_interrupted: || {
                                    this.has_deliverable_dispatch_pending_for_wait(
                                        cx.kernel,
                                        tid,
                                        carrick_abi::WaitSigMask::NONE,
                                    )
                                },
                                notification: Some(PipeWriteNotification::new(
                                    this.captured_file_table().epoll_wake_handle(),
                                    Arc::clone(cx.kernel.kernel()),
                                )),
                            },
                        );
                        if let DispatchOutcome::Returned { value } = outcome {
                            if value > 0 {
                                this.notify_inmem_epoll();
                                this.fasync_notify_after_write(cx.kernel, &open_file, value);
                            }
                        }
                        return Ok(this.raise_sigpipe_on_epipe(cx, outcome));
                    }
                    OpenDescription::HostPipe {
                        base,
                        host_fd,
                        is_read_end,
                        pipe_id,
                        pty,
                        bidirectional,
                        write_kind,
                        stdio_stream,
                        ..
                    } => {
                        if let Some(stream) = *stdio_stream {
                            if stream == 0 {
                                return Ok(DispatchOutcome::errno(LINUX_EBADF));
                            }
                            if !this.io.inherits_host_stdio() {
                                let rearm_target = Arc::clone(&open_file.description);
                                drop(open);
                                drop(io_lease);
                                drop(open_file);
                                return this.write_owned_stdio_sink(
                                    cx,
                                    stream,
                                    bytes.to_vec(),
                                    Some(rearm_target),
                                );
                            }
                        }
                        // pty ends and O_RDWR FIFOs are bidirectional; only
                        // real one-way pipe ends are gated by is_read_end.
                        #[cfg(feature = "trace-tty")]
                        if bytes.contains(&0x0a) {
                            let hf = host_fd.raw();
                            let tt = unsafe { libc::isatty(hf) };
                            eprintln!(
                                "[PTYWRDBG] guest_fd={fd} desc_host_fd={hf} isatty={tt} pty={:?} is_read_end={is_read_end} bidir={bidirectional}",
                                pty.as_ref().map(|r| r.is_master)
                            );
                        }
                        if *is_read_end && pty.is_none() && !*bidirectional {
                            return Ok(DispatchOutcome::errno(LINUX_EBADF));
                        }
                        let (bytes_to_write, consumed_count) = if let Some(PtyRole {
                            index,
                            is_master: true,
                        }) = pty
                        {
                            let orig_len = bytes.len();
                            let forwarded = crate::kernel::tty::process_master_write(
                                cx.kernel.container().tty_registry(),
                                crate::kernel::tty::TtyKey::Pty(*index),
                                host_fd.raw(),
                                bytes,
                            );
                            let consumed = orig_len - forwarded.len();
                            (std::borrow::Cow::Owned(forwarded), consumed)
                        } else {
                            (std::borrow::Cow::Borrowed(bytes), 0)
                        };
                        let out = if bytes_to_write.is_empty() && consumed_count > 0 {
                            DispatchOutcome::returned_len_or_errno(consumed_count)
                        } else {
                            let Some(wait_authority) = slot_authority.map(WaitFdAuthority::logical)
                            else {
                                drop(open);
                                return Ok(DispatchOutcome::errno(LINUX_EBADF));
                            };
                            let host_wait_runner = this.host_wait_runner_for_ctx(cx);
                            let host_wait_ref =
                                host_wait_runner.as_ref().map(|r| r as &dyn HostWaitRunner);
                            let res = write_host_pipe(
                                bytes_to_write.as_ref(),
                                HostPipeWriteTarget::new(
                                    host_fd.raw(),
                                    Some(host_fd.clone()),
                                    nonblocking,
                                    *write_kind,
                                    tid,
                                    wait_authority,
                                    this.cross.host_signal(),
                                )
                                .with_pipe_state(this.host_pipe_capacity_state(
                                    base,
                                    *pipe_id,
                                    *is_read_end,
                                    *bidirectional,
                                    host_fd.raw(),
                                ))
                                .with_sigpipe(true)
                                .with_host_wait(host_wait_ref),
                            )?;
                            match res {
                                DispatchOutcome::Returned { value } => {
                                    let total = usize::try_from(value)
                                        .ok()
                                        .and_then(|v| v.checked_add(consumed_count));
                                    match total {
                                        Some(t) => DispatchOutcome::returned_len_or_errno(t),
                                        None => DispatchOutcome::errno(LINUX_EOVERFLOW),
                                    }
                                }
                                other => {
                                    if consumed_count > 0 {
                                        DispatchOutcome::returned_len_or_errno(consumed_count)
                                    } else {
                                        other
                                    }
                                }
                            }
                        };
                        // Signal-driven I/O: a write that added bytes makes the
                        // pipe's read end readable — the FASYNC readiness edge.
                        // Deliver the read end's owner signal (default SIGIO)
                        // via the fork-coherent registry (LTP fcntl31).
                        let written = match &out {
                            DispatchOutcome::Returned { value } => *value,
                            _ => 0,
                        };
                        drop(open);
                        this.fasync_notify_after_write(cx.kernel, &open_file, written);
                        return Ok(this.raise_sigpipe_on_epipe(cx, out));
                    }
                    OpenDescription::HostSocket { host_fd, type_, .. } => {
                        // write(2) on a connected socket maps directly to a
                        // host write(2). Unconnected sockets will surface
                        // their own ENOTCONN via the host.
                        let Some(wait_authority) = slot_authority.map(WaitFdAuthority::logical)
                        else {
                            drop(open);
                            return Ok(DispatchOutcome::errno(LINUX_EBADF));
                        };
                        let outbound_flow = open_file.description.common().outbound_flow();
                        let creds = this.cred_snapshot();
                        let task_id = u32::try_from(cx.kernel.task().key().id.raw()).unwrap_or(0);
                        let pid = crate::namespace::pid::ns_self_pid_for(cx.kernel, task_id) as i32;
                        let my_cred = crate::kernel::SocketPeerCred {
                            pid: crate::dispatch::abi_args::NsPid(pid),
                            uid: creds.ruid,
                            gid: creds.rgid,
                        };
                        let is_stream = *type_ == carrick_abi::LINUX_SOCK_STREAM;
                        let host_wait_runner = this.host_wait_runner_for_ctx(cx);
                        let host_wait_ref =
                            host_wait_runner.as_ref().map(|r| r as &dyn HostWaitRunner);
                        let out = write_host_pipe(
                            bytes,
                            HostPipeWriteTarget::new(
                                host_fd.raw(),
                                Some(host_fd.clone()),
                                nonblocking,
                                HostWriteKind::SocketLike,
                                tid,
                                wait_authority,
                                this.cross.host_signal(),
                            )
                            .with_socket_flow(outbound_flow, Some(my_cred), is_stream)
                            .with_host_wait(host_wait_ref),
                        )?;
                        // Signal-driven I/O readiness edge on the socket peer.
                        let written = match &out {
                            DispatchOutcome::Returned { value } => *value,
                            _ => 0,
                        };
                        drop(open);
                        this.fasync_notify_after_write(cx.kernel, &open_file, written);
                        return Ok(out);
                    }
                    OpenDescription::InMemorySocket { socket, .. } => {
                        let socket = Arc::clone(socket);
                        drop(open);
                        match socket.send_stream(bytes, Vec::new()) {
                            Ok(written) => {
                                this.notify_inmem_epoll();
                                return Ok(DispatchOutcome::returned_len_or_errno(written));
                            }
                            Err(LINUX_EAGAIN) if !nonblocking => {
                                return Ok(crate::dispatch::net::wait_in_memory_captured_slot(
                                    slot_authority,
                                    libc::POLLOUT,
                                    socket.get_sndtimeo(),
                                ));
                            }
                            Err(LINUX_EPIPE) => {
                                let outcome = DispatchOutcome::errno(LINUX_EPIPE);
                                return Ok(this.raise_sigpipe_on_epipe(cx, outcome));
                            }
                            Err(errno) => return Ok(DispatchOutcome::errno(errno)),
                        }
                    }
                    OpenDescription::Packet { socket, .. } => {
                        let socket = Arc::clone(socket);
                        drop(open);
                        return Ok(socket.sendto(cx.memory, bytes, 0, 0, 0));
                    }
                    OpenDescription::HostFile { .. } => {
                        unreachable!("host files are handled under shared description authority")
                    }
                    OpenDescription::InMemoryFile {
                        path,
                        contents,
                        offset,
                        writable,
                        max_size,
                        ..
                    } => {
                        if !*writable {
                            return Ok(DispatchOutcome::errno(LINUX_EBADF));
                        }
                        let write_offset = if LinuxOpenFlags::from_bits_truncate(
                            open_file.description.common().status_flags(),
                        )
                        .contains(LinuxOpenFlags::APPEND)
                        {
                            contents.read().len()
                        } else {
                            *offset
                        };
                        let bytes = match this.fsize_write_len(cx, write_offset as u64, bytes.len())
                        {
                            Ok(len) => &bytes[..len.min(bytes.len())],
                            Err(errno) => return Ok(DispatchOutcome::errno(errno)),
                        };
                        let end = match write_offset.checked_add(bytes.len()) {
                            Some(e) => e,
                            None => return Ok(DispatchOutcome::errno(LINUX_EFBIG)),
                        };
                        if end > *max_size {
                            return Ok(DispatchOutcome::errno(LINUX_EFBIG));
                        }
                        let mut data = contents.write();
                        if data.write_range(write_offset, bytes).is_err() {
                            return Ok(DispatchOutcome::errno(LINUX_EFBIG));
                        }
                        *offset = end;
                        this.fs.rootfs_vfs.notify_inode_changed(path, None);
                        outcome = DispatchOutcome::returned_len_or_errno(bytes.len());
                        writeback = None;
                    }
                    file @ OpenDescription::File { .. } => {
                        match write_file_description(
                            &open_file.description,
                            file,
                            bytes,
                            |offset, len| this.fsize_write_len(cx, offset, len),
                        ) {
                            Ok((written, range)) => {
                                outcome = written;
                                writeback = range;
                            }
                            Err(errno) => return Ok(DispatchOutcome::errno(errno)),
                        }
                    }
                    OpenDescription::SyntheticFile { path, .. }
                        if crate::vfs::proc::is_userns_map_path(path) =>
                    {
                        // Writing /proc/self/{uid_map,gid_map,setgroups}:
                        // the user-namespace map writers enforce the
                        // write-once / setgroups-gate / ≤5-line rules
                        // (docs/namespaces-design.md §4.3).
                        // The map named by /proc/self/uid_map is the
                        // CALLER's own, and the privilege verdict is read
                        // from the caller's own capability set — both off
                        // its task, so one guest process cannot rewrite
                        // another's maps.
                        let task = cx.kernel.task();
                        let privileged = task.caps().is_map_write_privileged();
                        let result = task.with_user_ns(|ns| {
                            crate::vfs::proc::write_userns_map(ns, privileged, path, bytes)
                        });
                        let outcome = match result {
                            Ok(n) => DispatchOutcome::returned_len_or_errno(n),
                            Err(errno) => DispatchOutcome::errno(errno),
                        };
                        drop(open);
                        this.notify_file_write_result(
                            cx.kernel,
                            modified_path.as_deref(),
                            &outcome,
                        );
                        return Ok(outcome);
                    }
                    OpenDescription::SyntheticFile { path, .. }
                        if crate::vfs::proc::is_writable_tunable_path(path) =>
                    {
                        // oom_score_adj PERSISTS the value (per-process,
                        // fork-inherited): tst_test's OOM protection
                        // (tst_memutils.c) writes -1000 to /proc/<pid>/oom_score_adj
                        // then reads it back, and every test that enables it TBROKs
                        // in setup otherwise. The rest (oom_adj/loginuid/
                        // timerslack_ns) carrick has no live state for, so
                        // accept-and-ignore.
                        //
                        // The VFS parses and validates; applying it is the
                        // dispatcher's job because only here is it known
                        // which backend owns per-process state. The write
                        // may name ANOTHER process, so it cannot be routed
                        // to "the current one" — LTP writes the library
                        // process's file from the test child.
                        let parsed = crate::vfs::proc::parse_tunable_write(path, bytes);
                        let outcome = match parsed {
                            Err(errno) => DispatchOutcome::errno(errno),
                            Ok(crate::vfs::proc::TunableWrite::Ignored) => {
                                DispatchOutcome::returned_len_or_errno(bytes.len())
                            }
                            Ok(crate::vfs::proc::TunableWrite::OomScoreAdj { pid, value }) => {
                                let target = match pid {
                                    Some(pid) => {
                                        crate::namespace::pid::ns_to_kernel_for(cx.kernel, pid)
                                    }
                                    None => u32::try_from(cx.kernel.task().key().id.raw()).ok(),
                                };
                                match this.hvpatch_process() {
                                    Some(process) => {
                                        if target.is_some_and(|target| {
                                            process
                                                .kernel_graph()
                                                .registry()
                                                .set_oom_score_adj(target, value)
                                        }) {
                                            DispatchOutcome::returned_len_or_errno(bytes.len())
                                        } else {
                                            // The process exited between
                                            // open(2) and write(2).
                                            DispatchOutcome::errno(LINUX_ESRCH)
                                        }
                                    }
                                    None => {
                                        crate::vfs::proc::set_single_process_oom_score_adj(value);
                                        DispatchOutcome::returned_len_or_errno(bytes.len())
                                    }
                                }
                            }
                        };
                        drop(open);
                        this.notify_file_write_result(
                            cx.kernel,
                            modified_path.as_deref(),
                            &outcome,
                        );
                        return Ok(outcome);
                    }
                    // write(2) on a perf event fd is EINVAL (verified
                    // against the Docker oracle), not EBADF.
                    OpenDescription::PerfEvent { .. } => {
                        return Ok(DispatchOutcome::errno(LINUX_EINVAL));
                    }
                    _ => return Ok(DispatchOutcome::errno(LINUX_EBADF)),
                }
                drop(open);
            }
            this.apply_file_writeback(writeback);
            this.notify_file_write_result(cx.kernel, modified_path.as_deref(), &outcome);
            return Ok(outcome);
        }
        // A stdio fd the guest explicitly closed (and did not reopen) is
        // genuinely closed: write is EBADF, not a host-stream/buffer write.
        if stdio_was_closed {
            return Ok(DispatchOutcome::errno(LINUX_EBADF));
        }
        // Bare stdio goes to the run's sink exactly like writev does —
        // never buffered when the sink is live: busybox ash writes its
        // post-Enter newline to fd 2 via write(2), and buffering it left
        // the newline stuck until exit.
        this.write_owned_stdio_sink(cx, fd, bytes.to_vec(), None)
    }

    define_syscall! {

        fn lseek(this, cx, fd: Fd, offset: u64, whence: u64) {
            // A delegated file's forwarded operation is served on the host
            // against the delegated object, with the code EL1 runs; the object
            // stays delegated. Only what that cannot serve exactly falls
            // through to the path below, whose accessor recalls first.
            if let Some(delegated) = this.open_file(fd.0)
                && delegated.description.delegation_handle() != 0
                && let Some(outcome) = crate::el1_delegation::serve_on_host(
                    cx.kernel,
                    &delegated.description,
                    62,
                    [offset, whence, 0],
                    &mut *cx.memory,
                )
            {
                return Ok(outcome);
            }
            let fd: Fd = fd;
            let offset = offset as i64;
            let Some(open_file) = this.open_file(fd.0) else {
                // lseek on stdio with no OpenDescription is, on Linux, a
                // valid call on an unseekable pipe/tty — kernel returns
                // ESPIPE, not EBADF. Returning EBADF confuses glibc's
                // ftell/fclose path into reporting "write error: Bad
                // file descriptor" after every successful write. BUT a
                // stdio fd the guest explicitly closed is genuinely closed:
                // lseek on it is EBADF, not ESPIPE.
                if is_stdio_fd(fd.0) && !this.stdio_is_closed(fd.0) {
                    return Ok(DispatchOutcome::errno(LINUX_ESPIPE));
                }
                return Ok(DispatchOutcome::errno(LINUX_EBADF));
            };
            let visible_self = proc_visible_self(cx.kernel);
            match this.lseek_description(&open_file.description, offset, whence, visible_self)? {
                Some(outcome) => Ok(outcome),
                None if is_stdio_fd(fd.0) && !this.stdio_is_closed(fd.0) => {
                    Ok(DispatchOutcome::errno(LINUX_ESPIPE))
                }
                None => Ok(DispatchOutcome::errno(LINUX_EBADF)),
            }

        }

        fn read(this, cx, fd: Fd, buf: GuestPtr, count: u64) {
            let fd: Fd = fd;
            if this.stdio_is_closed(fd.0) {
                return Ok(DispatchOutcome::errno(LINUX_EBADF));
            }

            let Ok(number) = FileSlotNumber::for_open_fd(fd.0) else {
                return Ok(DispatchOutcome::errno(LINUX_EBADF));
            };
            let files = this.captured_file_table();
            let (open_file, slot_authority) = match files.capture_open_slot_authority(number) {
                Some(pair) => pair,
                None if fd.0 == 0 => {
                    let address = buf.0;
                    let length =
                        usize::try_from(count).map_err(|_| DispatchError::LengthTooLarge(count))?;
                    let memory = &mut *cx.memory;
                    let completion_binding =
                        crate::kernel::continuation::output::ExactCompletionBinding::capture(
                            cx.kernel,
                            cx.execution_lease,
                        )
                        .ok();
                    let mut host_wait_releaser = SyscallHostWaitReleaser::new(
                        cx.kernel,
                        cx.host_wait,
                        cx.execution_lease,
                        cx.mm_executor.as_deref_mut(),
                    );
                    let host_wait_runner = host_wait_releaser.as_mut().map(|r| this.host_wait_runner(r));
                    let host_wait_ref = host_wait_runner.as_ref().map(|r| r as &dyn HostWaitRunner);
                    crate::dispatch::net::set_host_nonblocking(0);
                    if host_wait_ref.is_some() {
                        super::resources::stage_io_rearm(
                            cx.kernel,
                            crate::dispatch::net::IoRearm::read(None),
                        )?;
                    }
                    return read_host_pipe(
                    cx.kernel,
                        memory,
                        address,
                        length,
                        HostPipeReadTarget::new(
                            0,
                            None,
                            false,
                            WaitFdAuthority::internal(InternalWaitKind::CarrierControl),
                        )
                        .with_host_wait(host_wait_ref)
                        .with_completion_binding(completion_binding.as_ref()),
                    );
                }
                None => return Ok(DispatchOutcome::errno(LINUX_EBADF)),
            };

            // A delegated file's forwarded operation is served on the host
            // against the delegated object, with the code EL1 runs; the object
            // stays delegated. Only what that cannot serve exactly falls
            // through to the path below, whose accessor recalls first.
            if open_file.description.delegation_handle() != 0
                && let Some(outcome) = crate::el1_delegation::serve_on_host(
                    cx.kernel,
                    &open_file.description,
                    63,
                    [buf.raw(), count, 0],
                    &mut *cx.memory,
                )
            {
                return Ok(outcome);
            }

            let status_flags = open_file.description.common().status_flags();
            // An O_PATH descriptor is not open for I/O (open13 → EBADF).
            if LinuxOpenFlags::from_bits_truncate(status_flags).contains(LinuxOpenFlags::PATH) {
                return Ok(DispatchOutcome::errno(LINUX_EBADF));
            }
            if open_file.is_io_uring_backing() {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            }
            // memfd_secret: no file read method → EINVAL (memfdsecret probe).
            if open_file.description.common().secretmem() {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            }
            if (is_stdio_fd(fd.0) || open_file.is_pty())
                && this.fd_is_controlling_tty(cx.kernel, fd.0)
                && cx.kernel.kernel().tty_caller_is_background(cx.kernel)
            {
                let tid = Self::ctx_tid(cx);
                let orphaned = cx.kernel.kernel().caller_process_group_is_orphaned(cx.kernel);
                let ign_ttin = this.signal_is_ignored(cx.kernel, crate::linux_abi::LINUX_SIGTTIN);
                let blk_ttin = this.signal_blocked(cx.kernel, tid, crate::linux_abi::LINUX_SIGTTIN);
                if orphaned || ign_ttin || blk_ttin {
                    return Ok(DispatchOutcome::errno(carrick_abi::LINUX_EIO));
                }
                if let Ok(signal) = crate::kernel::LinuxSignal::for_signal_number(crate::linux_abi::LINUX_SIGTTIN) {
                    cx.kernel.kernel().post_signal_to_process_group(
                        cx.kernel.container().id(),
                        cx.kernel.task().process_group(),
                        signal,
                    );
                }
                return Ok(DispatchOutcome::errno(LINUX_EINTR));
            }
            let address = buf.0;
            let length =
                usize::try_from(count).map_err(|_| DispatchError::LengthTooLarge(count))?;
            // Calling thread id (for signalfd drain). Taken before borrowing
            // cx.memory mutably below.
            let tid = Self::ctx_tid(cx);
            let memory = &mut *cx.memory;
            let completion_binding =
                crate::kernel::continuation::output::ExactCompletionBinding::capture(
                    cx.kernel,
                    cx.execution_lease,
                )
                .ok();
            let mut host_wait_releaser = SyscallHostWaitReleaser::new(
                cx.kernel,
                cx.host_wait,
                cx.execution_lease,
                cx.mm_executor.as_deref_mut(),
            );
            let host_wait_runner = host_wait_releaser.as_mut().map(|r| this.host_wait_runner(r));
            let host_wait_ref = host_wait_runner.as_ref().map(|r| r as &dyn HostWaitRunner);
            let nonblocking = LinuxOpenFlags::from_bits_truncate(status_flags)
                .contains(LinuxOpenFlags::NONBLOCK);
            this.inotify_emit_for_open_file(fd.0, &open_file, carrick_abi::LINUX_IN_ACCESS);
            this.fanotify_emit_for_open_file(
                cx.kernel,
                fd.0,
                &open_file,
                carrick_abi::LinuxFanotifyEvents::ACCESS,
            );

            if host_wait_ref.is_some() {
                super::resources::stage_io_rearm(
                    cx.kernel,
                    crate::dispatch::net::IoRearm::read(Some(Arc::clone(&open_file.description))),
                )?;
            }
            let _read_lease = if open_file.description.inspect_kind(|open| matches!(
                open, OpenDescription::PipeReader { .. } | OpenDescription::EventFd { .. }
            )) == Some(true) {
                let Some(lease) = files.retain_slot_lease(slot_authority) else {
                    return Ok(DispatchOutcome::errno(LINUX_EBADF));
                };
                Some(lease)
            } else { None };
            this.read_description(
                memory,
                &open_file.description,
                address,
                length,
                nonblocking,
                Some(TaskRead {
                    kernel: cx.kernel,
                    registry: cx.thread.as_ref().map(|thread| thread.registry),
                    reporter: cx.reporter,
                    files: &files,
                    slot_authority,
                    read_lease: _read_lease,
                    fd,
                    tid,
                    host_wait: host_wait_ref,
                    completion_binding: completion_binding.as_ref(),
                }),
            )

        }

        fn readv(this, cx, fd: Fd, iov: GuestPtr, vlen: u64) {

            let fd: Fd = fd;
            // memfd_secret: no file read method → EINVAL (memfdsecret probe).
            if this.fd_is_secretmem(fd.0) {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            }
            let iov = iov.0;
            let iovcnt =
                usize::try_from(vlen).map_err(|_| DispatchError::LengthTooLarge(vlen))?;
            let tid = Self::ctx_tid(cx);
            let memory = &mut *cx.memory;
            let completion_binding =
                crate::kernel::continuation::output::ExactCompletionBinding::capture(
                    cx.kernel,
                    cx.execution_lease,
                )
                .ok();
            let mut host_wait_releaser = SyscallHostWaitReleaser::new(
                cx.kernel,
                cx.host_wait,
                cx.execution_lease,
                cx.mm_executor.as_deref_mut(),
            );
            let host_wait_runner = host_wait_releaser.as_mut().map(|r| this.host_wait_runner(r));
            let host_wait_ref = host_wait_runner.as_ref().map(|r| r as &dyn HostWaitRunner);
            let iovecs = match read_iovecs_from(memory, iov, iovcnt, Vec::new(), 0) {
                Ok(ReadIovecsOutcome::Ready(iovecs)) => iovecs,
                Ok(ReadIovecsOutcome::Suspended { suspension, .. }) => {
                    return Ok(DispatchOutcome::from_owner_memory_read_wait(suspension.wait));
                }
                Err(error) => return Ok(error.into_outcome()),
            };
            let Some(open_file) = this.open_file(fd.0) else {
                return Ok(DispatchOutcome::errno(LINUX_EBADF));
            };
            if host_wait_ref.is_some() {
                super::resources::stage_io_rearm(
                    cx.kernel,
                    crate::dispatch::net::IoRearm::read(Some(Arc::clone(&open_file.description))),
                )?;
            }
            let nonblocking = this.io_is_nonblocking(fd.0, 0);
            let Some(mut open) = crate::kernel::FileDescription::write_for_io(&open_file.description) else {
                return Ok(DispatchOutcome::errno(LINUX_EBADF));
            };
            if let OpenDescription::EventFd { state, .. } = &*open {
                let state = Arc::clone(state);
                drop(open);
                let total = iovecs.iter().try_fold(0u64, |n, i| n.checked_add(i.iov_len).ok_or(LINUX_EINVAL))?;
                if total == 0 { return Ok(DispatchOutcome::Returned { value: 0 }); }
                if total < 8 { return Ok(DispatchOutcome::errno(LINUX_EINVAL)); }
                let Some(authority) = this.captured_slot_authority(fd.0) else {
                    return Ok(DispatchOutcome::errno(LINUX_EBADF));
                };
                let mut copied = false;
                let result = state.read_with(|value| {
                    copied = matches!(read_from_contents_at(memory, &value.to_ne_bytes(), 0, &iovecs), Ok(8));
                    // Linux eventfd read_iter consumes the counter even when
                    // the user copy faults (native vector-fault oracle).
                    true
                });
                return Ok(match result {
                    Ok(_) if copied => DispatchOutcome::Returned { value: 8 },
                    Ok(_) => DispatchOutcome::errno(LINUX_EFAULT),
                    Err(LINUX_EAGAIN) => would_block_outcome(-1, libc::POLLIN, nonblocking, None, WaitFdAuthority::logical(authority)),
                    Err(errno) => DispatchOutcome::errno(errno),
                });
            }
            // readv() on a regular file opened write-only (O_WRONLY) → EBADF.
            if matches!(
                &*open,
                OpenDescription::File { .. }
                    | OpenDescription::SyntheticFile { .. }
                    | OpenDescription::HostFile { .. }
            ) && open_file.description.common().status_flags() & LINUX_O_ACCMODE == LINUX_O_WRONLY
            {
                return Ok(DispatchOutcome::errno(LINUX_EBADF));
            }
            // Real host file: readv via the kernel fd (advances the shared
            // offset). Fill each iovec sequentially.
            if let OpenDescription::HostFile { host_fd, .. } = &*open {
                let hfd = host_fd.raw();
                let owner = Some(host_fd.clone());
                host_fd.record_sequential_io();
                if host_wait_ref.is_none() {
                    if let Some(targets) = prepare_readv_targets(memory, &iovecs)? {
                        if targets.host_iovecs.is_empty() {
                            return Ok(DispatchOutcome::Returned { value: 0 });
                        }
                        let iovcnt =
                            i32::try_from(targets.host_iovecs.len()).map_err(|_| LINUX_EINVAL)?;
                        let n = {
                            let _host_write = carrick_guest_mem::HostWriteGuard::new(
                                memory,
                                &targets.guest_ranges,
                            ).map_err(|_| LINUX_EFAULT)?;
                            unsafe { libc::readv(hfd, targets.host_iovecs.as_ptr(), iovcnt) }
                        };
                        let n = n.host_syscall_errno()?;
                        return Ok(DispatchOutcome::returned_isize_or_errno(n));
                    }
                }
                drop(open);
                let outcome = Self::read_host_pipe_iovecs(
                    cx.kernel,
                    memory,
                    &iovecs,
                    HostPipeReadTarget::new(
                        hfd,
                        owner,
                        false,
                        WaitFdAuthority::logical(
                            this.captured_slot_authority(fd.0).ok_or(LINUX_EBADF)?,
                        ),
                    )
                    .with_host_wait(host_wait_ref)
                    .with_completion_binding(completion_binding.as_ref()),
                )?;
                return Ok(outcome);
            }
            match &*open {
                OpenDescription::HostPipe {
                    host_fd,
                    is_read_end,
                    pty,
                    bidirectional,
                    ..
                } => {
                    if !*is_read_end && pty.is_none() && !*bidirectional {
                        return Ok(DispatchOutcome::errno(LINUX_EBADF));
                    }
                    let hfd = host_fd.raw();
                    let owner = Some(host_fd.clone());
                    let pty_role = *pty;
                    drop(open);
                    let staged_capacity = iovecs.iter().try_fold(0usize, |total, iovec| {
                        usize::try_from(iovec.iov_len)
                            .ok()
                            .and_then(|length| total.checked_add(length))
                    });
                    let Some(staged_capacity) = staged_capacity else {
                        return Ok(DispatchOutcome::errno(LINUX_EINVAL));
                    };
                    let staged = this.take_staged_splice_pipe_bytes(
                        fd.0,
                        staged_capacity.min(crate::dispatch::MAX_RW_COUNT),
                    )?;
                    if !staged.is_empty() {
                        let read_len = read_from_contents_at(memory, &staged, 0, &iovecs)?;
                        if read_len < staged.len() {
                            this.restore_splice_pipe_bytes(fd.0, &staged[read_len..]);
                        }
                        return Ok(DispatchOutcome::returned_len_or_errno(read_len));
                    }
                    let outcome = Self::read_host_pipe_iovecs(
                    cx.kernel,
                        memory,
                        &iovecs,
                        HostPipeReadTarget::new(
                            hfd,
                            owner,
                            nonblocking,
                            WaitFdAuthority::logical(
                                this.captured_slot_authority(fd.0).ok_or(LINUX_EBADF)?,
                            ),
                        )
                        .with_host_wait(host_wait_ref)
                        .with_completion_binding(completion_binding.as_ref()),
                    )?;
                    return Ok(match (pty_role, outcome) {
                        (
                            Some(crate::vfs::PtyRole {
                                is_master: true, ..
                            }),
                            DispatchOutcome::Returned { value: 0 },
                        ) => DispatchOutcome::errno(LINUX_EIO),
                        (_, outcome) => outcome,
                    });
                }
                OpenDescription::HostSocket { host_fd, type_, .. } => {
                    let is_stream = *type_ == carrick_abi::LINUX_SOCK_STREAM;
                    let hfd = host_fd.raw();
                    let owner = Some(host_fd.clone());
                    drop(open);
                    let flows = open_file.description.common().socket_flows();
                    let res = Self::read_host_pipe_iovecs(
                    cx.kernel,
                        memory,
                        &iovecs,
                        HostPipeReadTarget::new(
                            hfd,
                            owner,
                            nonblocking,
                            WaitFdAuthority::logical(
                                this.captured_slot_authority(fd.0).ok_or(LINUX_EBADF)?,
                            ),
                        )
                        .with_socket_flow(flows.as_ref().map(|f| &f.inbound), is_stream)
                        .with_host_wait(host_wait_ref)
                        .with_completion_binding(completion_binding.as_ref()),
                    )?;
                    return Ok(res);
                }
                OpenDescription::InMemorySocket { socket, .. } => {
                    let socket = Arc::clone(socket);
                    drop(open);
                    let mut total = 0i64;
                    for iov in &iovecs {
                        let len = usize::try_from(iov.iov_len)
                            .map_err(|_| DispatchError::LengthTooLarge(iov.iov_len))?;
                        if len == 0 {
                            continue;
                        }
                        let mut buf = vec![0u8; len];
                        match socket.recv_stream(&mut buf, 0) {
                            Ok((read_len, _)) => {
                                if read_len > 0 {
                                    if memory.write_bytes(iov.iov_base, &buf[..read_len]).is_err() {
                                        return Ok(DispatchOutcome::errno(LINUX_EFAULT));
                                    }
                                    total += read_len as i64;
                                    if read_len < len {
                                        break;
                                    }
                                } else {
                                    break;
                                }
                            }
                            Err(LINUX_EAGAIN) if total > 0 => break,
                            Err(LINUX_EAGAIN) => {
                                if nonblocking {
                                    return Ok(DispatchOutcome::errno(LINUX_EAGAIN));
                                }
                                return Ok(crate::dispatch::net::wait_in_memory_slot(
                                    &this.captured_file_table(),
                                    fd.0, libc::POLLIN,
                                    socket.get_rcvtimeo(),
                                ));
                            }
                            Err(errno) => return Ok(DispatchOutcome::errno(errno)),
                        }
                    }
                    return Ok(DispatchOutcome::Returned { value: total });
                }
                OpenDescription::PipeReader { pipe, .. } => {
                    let pipe = Arc::clone(pipe);
                    let flags = open_file.description.common().status_flags();
                    drop(open);
                    let Some(read_lease) = open_file.description.retain_fd_lease() else {
                        return Ok(DispatchOutcome::errno(LINUX_EBADF));
                    };
                    let Some(authority) = this.captured_slot_authority(fd.0).map(WaitFdAuthority::logical) else {
                        return Ok(DispatchOutcome::errno(LINUX_EBADF));
                    };
                    return super::pipe::OwnedPipeRead::new(
                        cx.kernel, pipe, read_lease, iovecs, flags, authority,
                    ).resume(cx.kernel, memory);
                }
                _ => {}
            }
            let read_len = match &mut *open {
                OpenDescription::Closed { .. } => {
                    return Ok(DispatchOutcome::errno(LINUX_EBADF));
                }
                OpenDescription::File {
                    contents, offset, ..
                } => {
                    let read_len = read_from_file_contents_at(memory, contents, *offset, &iovecs)?;
                    *offset += read_len;
                    read_len
                }
                OpenDescription::SyntheticFile {
                    contents,
                    offset,
                    origin,
                    ..
                } => {
                    if let carrick_vfs::SyntheticOrigin::ProcSyscall {
                        read_errno: Some(errno),
                        ..
                    } = *origin
                    {
                        return Ok(DispatchOutcome::errno(errno));
                    }
                    let read_len = read_from_contents_at(memory, contents, *offset, &iovecs)?;
                    *offset += read_len;
                    read_len
                }
                OpenDescription::ProcExecutable {
                    executable, offset, ..
                } => {
                    let total = iovecs.iter().try_fold(0usize, |total, iovec| {
                        total.checked_add(usize::try_from(iovec.iov_len).map_err(|_| LINUX_EINVAL)?).ok_or(LINUX_EINVAL)
                    })?;
                    let contents = retained_executable_bytes(executable, *offset, total)?;
                    let read_len = read_from_contents_at(memory, &contents, 0, &iovecs)?;
                    *offset += read_len;
                    read_len
                }
                OpenDescription::InMemoryFile {
                    contents, offset, ..
                } => {
                    let data = contents.read();
                    let read_len = read_from_sparse_buffer_at(memory, &data, *offset, &iovecs)?;
                    *offset += read_len;
                    read_len
                }
                OpenDescription::SyntheticDevice { kind, .. } => {
                    read_from_synthetic_device_iovecs(memory, *kind, &iovecs)?
                }
                OpenDescription::VirtualConsole { .. } => 0,
                OpenDescription::HostFile { .. } => {
                    return Ok(DispatchOutcome::errno(LINUX_EINVAL));
                }
                // readv on a directory is EISDIR (readv02). Other non-regular
                // fds keep EINVAL here (readv on a pipe/socket reading at the
                // current offset is a separate, untested path).
                OpenDescription::Directory { .. } => {
                    return Ok(DispatchOutcome::errno(LINUX_EISDIR));
                }
                OpenDescription::PipeWriter { .. } => {
                    return Ok(DispatchOutcome::errno(LINUX_EBADF));
                }
                OpenDescription::EventFd { .. }
                | OpenDescription::TimerFd { .. }
                | OpenDescription::Epoll { .. }
                | OpenDescription::Pidfd { .. }
                | OpenDescription::Inotify { .. }
                | OpenDescription::Fanotify { .. }
                | OpenDescription::PipeReader { .. }
                | OpenDescription::HostPipe { .. }
                | OpenDescription::HostSocket { .. }
                | OpenDescription::InMemorySocket { .. }
                | OpenDescription::SignalFd { .. }
                | OpenDescription::PerfEvent { .. }
                | OpenDescription::FsContext { .. }
                | OpenDescription::Mqueue { .. }
                | OpenDescription::BpfMap { .. }
                | OpenDescription::BpfProg { .. }
                | OpenDescription::Netlink { .. }
                | OpenDescription::Packet { .. } => {
                    return Ok(DispatchOutcome::errno(LINUX_EINVAL));
                }
            };
            Ok(DispatchOutcome::returned_len_or_errno(read_len))

        }

        fn pread64(this, cx, fd: Fd, buf: GuestPtr, count: u64, offset: u64) {
            // A delegated file's forwarded operation is served on the host
            // against the delegated object, with the code EL1 runs; the object
            // stays delegated. Only what that cannot serve exactly falls
            // through to the path below, whose accessor recalls first.
            if let Some(delegated) = this.open_file(fd.0)
                && delegated.description.delegation_handle() != 0
                && let Some(outcome) = crate::el1_delegation::serve_on_host(
                    cx.kernel,
                    &delegated.description,
                    67,
                    [buf.raw(), count, offset],
                    &mut *cx.memory,
                )
            {
                return Ok(outcome);
            }

            let fd: Fd = fd;
            // An O_PATH descriptor is not open for I/O (open13 → EBADF).
            if this.fd_is_o_path(fd.0) {
                return Ok(DispatchOutcome::errno(LINUX_EBADF));
            }
            // memfd_secret: no file read method → EINVAL (memfdsecret probe).
            if this.fd_is_secretmem(fd.0) {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            }
            let buffer = buf.0;
            let length =
                usize::try_from(count).map_err(|_| DispatchError::LengthTooLarge(count))?;
            let offset =
                usize::try_from(offset).map_err(|_| DispatchError::LengthTooLarge(offset))?;
            let memory = &mut *cx.memory;
            let completion_binding =
                crate::kernel::continuation::output::ExactCompletionBinding::capture(
                    cx.kernel,
                    cx.execution_lease,
                )
                .ok();
            let mut host_wait_releaser = SyscallHostWaitReleaser::new(
                cx.kernel,
                cx.host_wait,
                cx.execution_lease,
                cx.mm_executor.as_deref_mut(),
            );
            let host_wait_runner = host_wait_releaser.as_mut().map(|r| this.host_wait_runner(r));
            let host_wait_ref = host_wait_runner.as_ref().map(|r| r as &dyn HostWaitRunner);
            let Some(open_file) = this.open_file(fd.0) else {
                return Ok(DispatchOutcome::errno(LINUX_EBADF));
            };
            if host_wait_ref.is_some() {
                super::resources::stage_io_rearm(
                    cx.kernel,
                    crate::dispatch::net::IoRearm::read(Some(Arc::clone(&open_file.description))),
                )?;
            }
            let slot_authority = || this.captured_slot_authority(fd.0).map(WaitFdAuthority::logical);
            this.pread_description_with_binding(
                super::IoCaller::Task(cx.kernel),
                memory,
                &open_file.description,
                buffer,
                length,
                offset,
                &slot_authority,
                host_wait_ref,
                completion_binding.as_ref(),
            )

        }

        fn preadv(this, cx, fd: Fd, iov: GuestPtr, vlen: u64, pos_l: u64, pos_h: u64, rwf: u64) {

            let fd: Fd = fd;
            // memfd_secret: no file read method → EINVAL (memfdsecret probe).
            if this.fd_is_secretmem(fd.0) {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            }
            let iov = iov.0;
            let iovcnt =
                usize::try_from(vlen).map_err(|_| DispatchError::LengthTooLarge(vlen))?;
            let offset =
                usize::try_from(pos_l).map_err(|_| DispatchError::LengthTooLarge(pos_l))?;
            // preadv2 (canonical 286) treats offset == -1 as "use (and advance)
            // the current file offset" — readv semantics. Plain preadv (69) has
            // no such case, and would hand -1 straight to the host preadv → EINVAL
            // (the preadv201 failure). The trailing RWF_* flags arg (raw_args[5])
            // is advisory for our host-file backing; RWF_HIPRI is a priority hint
            // here, so preadv2(off, RWF_HIPRI) reads like preadv.
            let is_preadv2 = cx.number() == 286;
            let read_at_current = is_preadv2 && (pos_l as i64) == -1;
            // preadv2's RWF_* flags: any bit outside RWF_SUPPORTED is rejected by
            // Linux's kiocb_set_rw_flags() with EOPNOTSUPP (preadv202 passes
            // flag=-1 and expects EOPNOTSUPP, NOT EINVAL). RWF_NOWAIT on our
            // buffered host backing likewise cannot be honored → EOPNOTSUPP. The
            // known-but-advisory bits (HIPRI/DSYNC/SYNC/APPEND) are accepted.
            if is_preadv2
                && rwf
                    & !(crate::linux_abi::LINUX_RWF_SUPPORTED
                        & !crate::linux_abi::LINUX_RWF_NOWAIT)
                    != 0
            {
                return Ok(DispatchOutcome::errno(LINUX_EOPNOTSUPP));
            }
            let memory = &mut *cx.memory;
            let completion_binding =
                crate::kernel::continuation::output::ExactCompletionBinding::capture(
                    cx.kernel,
                    cx.execution_lease,
                )
                .ok();
            let mut host_wait_releaser = SyscallHostWaitReleaser::new(
                cx.kernel,
                cx.host_wait,
                cx.execution_lease,
                cx.mm_executor.as_deref_mut(),
            );
            let host_wait_runner = host_wait_releaser.as_mut().map(|r| this.host_wait_runner(r));
            let host_wait_ref = host_wait_runner.as_ref().map(|r| r as &dyn HostWaitRunner);
            let iovecs = read_iovecs(memory, iov, iovcnt)?;
            let Some(open_file) = this.open_file(fd.0) else {
                return Ok(DispatchOutcome::errno(LINUX_EBADF));
            };
            if host_wait_ref.is_some() {
                super::resources::stage_io_rearm(
                    cx.kernel,
                    crate::dispatch::net::IoRearm::read(Some(Arc::clone(&open_file.description))),
                )?;
            }
            let Some(open) = crate::kernel::FileDescription::read_for_io(&open_file.description) else {
                return Ok(DispatchOutcome::errno(LINUX_EBADF));
            };
            // preadv reads the fd, so a regular file descriptor not open for reading
            // (O_WRONLY) is EBADF (preadv02 "not open for reading" case), exactly
            // as the kernel rejects it before touching the data. Non-seekable
            // descriptions (pipes, sockets, FIFOs) return ESPIPE on positional read.
            if matches!(&*open, OpenDescription::HostFile { .. })
                && open_file.description.common().status_flags() & LINUX_O_ACCMODE == LINUX_O_WRONLY
            {
                return Ok(DispatchOutcome::errno(LINUX_EBADF));
            }
            // Real host file: positional readv via libc::pread per iovec
            // (kernel offset untouched).
            if let Some(host_io) = HostFileIo::from_read(&open) {
                let hfd = host_io.raw();
                if host_wait_ref.is_none() {
                    if let Some(targets) = prepare_readv_targets(memory, &iovecs)? {
                        if targets.host_iovecs.is_empty() {
                            return Ok(DispatchOutcome::Returned { value: 0 });
                        }
                        let iovcnt =
                            i32::try_from(targets.host_iovecs.len()).map_err(|_| LINUX_EINVAL)?;
                        let n = {
                            let _host_write = carrick_guest_mem::HostWriteGuard::new(
                                memory,
                                &targets.guest_ranges,
                            ).map_err(|_| LINUX_EFAULT)?;
                            unsafe {
                                if read_at_current {
                                    libc::readv(hfd, targets.host_iovecs.as_ptr(), iovcnt)
                                } else {
                                    libc::preadv(
                                        hfd,
                                        targets.host_iovecs.as_ptr(),
                                        iovcnt,
                                        offset as libc::off_t,
                                    )
                                }
                            }
                        };
                        let n = n.host_syscall_errno()?;
                        return Ok(DispatchOutcome::returned_isize_or_errno(n));
                    }
                }
                let Some(wait_authority) = this
                    .captured_slot_authority(fd.0)
                    .map(WaitFdAuthority::logical)
                else {
                    return Ok(DispatchOutcome::errno(LINUX_EBADF));
                };
                let mut total = 0i64;
                let mut cur = offset;
                for iov in &iovecs {
                    let len = usize::try_from(iov.iov_len)
                        .map_err(|_| DispatchError::LengthTooLarge(iov.iov_len))?;
                    if len == 0 {
                        continue;
                    }
                    let target = HostPipeReadTarget::new(
                        hfd,
                        None,
                        false,
                        wait_authority.clone(),
                    )
                    .with_host_wait(host_wait_ref)
                    .with_completion_binding(completion_binding.as_ref());
                    let outcome = if read_at_current {
                        read_host_pipe(cx.kernel, memory, iov.iov_base, len, target)?
                    } else {
                        read_host_pipe_at(cx.kernel, memory, iov.iov_base, len, cur as i64, target)?
                    };
                    match outcome {
                        DispatchOutcome::Returned { value } => {
                            total += value;
                            cur += value as usize;
                            if (value as usize) < len {
                                break;
                            }
                        }
                        DispatchOutcome::OutputSuspended(mut pending) => {
                            if total > 0 {
                                pending.add_prior_host_read_delivered(total as usize);
                            }
                            return Ok(DispatchOutcome::OutputSuspended(pending));
                        }
                        DispatchOutcome::Errno { errno } => return Ok(DispatchOutcome::errno(errno)),
                        other => return Ok(other),
                    }
                }
                drop(open);
                return Ok(DispatchOutcome::Returned { value: total });
            }
            let read_len = match &*open {
                OpenDescription::Closed { .. } => {
                    return Ok(DispatchOutcome::errno(LINUX_EBADF));
                }
                OpenDescription::File { contents, .. } => {
                    read_from_file_contents_at(memory, contents, offset, &iovecs)?
                }
                OpenDescription::SyntheticFile {
                    contents, origin, ..
                } => {
                    if let carrick_vfs::SyntheticOrigin::ProcSyscall {
                        read_errno: Some(errno),
                        ..
                    } = *origin
                    {
                        return Ok(DispatchOutcome::errno(errno));
                    }
                    read_from_contents_at(memory, contents, offset, &iovecs)?
                }
                OpenDescription::ProcExecutable { executable, .. } => {
                    let total = iovecs.iter().try_fold(0usize, |total, iovec| {
                        total.checked_add(usize::try_from(iovec.iov_len).map_err(|_| LINUX_EINVAL)?).ok_or(LINUX_EINVAL)
                    })?;
                    let contents = retained_executable_bytes(executable, offset, total)?;
                    read_from_contents_at(memory, &contents, 0, &iovecs)?
                }
                OpenDescription::InMemoryFile { contents, .. } => {
                    let data = contents.read();
                    read_from_sparse_buffer_at(memory, &data, offset, &iovecs)?
                }
                OpenDescription::SyntheticDevice { kind, .. } => {
                    read_from_synthetic_device_iovecs(memory, *kind, &iovecs)?
                }
                OpenDescription::HostFile { .. } => {
                    return Ok(DispatchOutcome::errno(LINUX_EINVAL));
                }
                OpenDescription::Directory { .. } => {
                    return Ok(DispatchOutcome::errno(LINUX_EISDIR));
                }
                OpenDescription::EventFd { .. }
                | OpenDescription::TimerFd { .. }
                | OpenDescription::Epoll { .. }
                | OpenDescription::Pidfd { .. }
                | OpenDescription::Inotify { .. }
                | OpenDescription::Fanotify { .. }
                | OpenDescription::PipeReader { .. }
                | OpenDescription::PipeWriter { .. }
                | OpenDescription::HostPipe { .. }
                | OpenDescription::HostSocket { .. }
                | OpenDescription::SignalFd { .. }
                | OpenDescription::PerfEvent { .. }
                | OpenDescription::FsContext { .. }
                | OpenDescription::Mqueue { .. }
                | OpenDescription::BpfMap { .. }
                | OpenDescription::BpfProg { .. }
                | OpenDescription::VirtualConsole { .. }
                | OpenDescription::Netlink { .. }
                | OpenDescription::InMemorySocket { .. }
                | OpenDescription::Packet { .. } => {
                    // Positional read on a non-seekable fd → ESPIPE; directory →
                    // EISDIR (above). preadv02.
                    return Ok(DispatchOutcome::errno(LINUX_ESPIPE));
                }
            };
            Ok(DispatchOutcome::returned_len_or_errno(read_len))

        }

        fn pwrite64_dispatch(this, cx, fd: Fd, buf: GuestPtr, count: u64, offset: u64) {
            let fd = fd.0;
            let (open_file, slot_authority) = this.open_file_with_authority(fd).unzip();
            // A delegated file's forwarded operation is served on the host
            // against the delegated object, with the code EL1 runs; the object
            // stays delegated. Only what that cannot serve exactly falls
            // through to the path below, whose accessor recalls first.
            if let Some(ref delegated) = open_file
                && delegated.description.delegation_handle() != 0
                && let Some(outcome) = crate::el1_delegation::serve_on_host(
                    cx.kernel,
                    &delegated.description,
                    68,
                    [buf.raw(), count, offset],
                    &mut *cx.memory,
                )
            {
                return Ok(outcome);
            }

            if let Some(ref of) = open_file {
                let common = of.description.common();
                // An O_PATH descriptor is not open for I/O (open13 → EBADF).
                if LinuxOpenFlags::from_bits_truncate(common.status_flags())
                    .contains(LinuxOpenFlags::PATH)
                {
                    return Ok(DispatchOutcome::errno(LINUX_EBADF));
                }
                // memfd_secret: no file write method → EINVAL (memfdsecret probe).
                if common.secretmem() {
                    return Ok(DispatchOutcome::errno(LINUX_EINVAL));
                }
            }
            let address = buf.0;
            let length =
                usize::try_from(count).map_err(|_| DispatchError::LengthTooLarge(count))?;
            let offset = i64::from_ne_bytes(offset.to_ne_bytes());
            if offset < 0 {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            }
            let tid = Self::ctx_tid(cx);
            let io_lease = open_file
                .as_ref()
                .and_then(|file| file.description.retain_fd_lease());
            let target = WriteTarget {
                fd,
                tid,
                thread: cx.kernel.thread().key(),
                open_file,
                slot_authority,
                io_lease,
                stdio_was_closed: this.stdio_is_closed(fd),
            };
            // A zero-length write never accesses the buffer — `pwrite(fd, NULL,
            // 0)` returns 0, NOT EFAULT (Linux checks count before touching the
            // buffer; LTP pwrite03). Only read guest memory when count > 0.
            let bytes = if length == 0 {
                Vec::new()
            } else {
                match (*cx.memory).read_bytes_prefix(address, length) {
                    Ok(b) => b,
                    Err(MemoryError::ReadSuspended(suspension)) => {
                        return Ok(this.suspend_write_copy_in(
                            target,
                            OwnedCopyInOperation::Pwrite64 { length, offset },
                            *suspension,
                        ));
                    }
                    Err(_) => {
                        return Ok(DispatchOutcome::errno(LINUX_EFAULT));
                    }
                }
            };
            this.pwrite64_from_task(cx, target, bytes, length, offset)
        }

        fn pwritev_dispatch(this, cx, fd: Fd, iov: GuestPtr, vlen: u64, pos_l: u64, pos_h: u64, rwf: u64) {
            let fd = fd.0;
            let (open_file, slot_authority) = this.open_file_with_authority(fd).unzip();
            // memfd_secret: no file write method → EINVAL (memfdsecret probe).
            if open_file
                .as_ref()
                .is_some_and(|of| of.description.common().secretmem())
            {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            }
            let iov = iov.0;
            let iovcnt =
                usize::try_from(vlen).map_err(|_| DispatchError::LengthTooLarge(vlen))?;
            if iovcnt > LINUX_IOV_MAX {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            }
            let tid = Self::ctx_tid(cx);
            let offset = i64::from_ne_bytes(pos_l.to_ne_bytes());
            // pwritev2 (canonical 287) treats offset == -1 as "use (and advance)
            // the current file offset" — writev semantics. Plain pwritev (70) has
            // no such case. The trailing RWF_* flags arg is advisory for our
            // host-file backing; RWF_HIPRI writes like pwritev.
            let is_pwritev2 = cx.number() == 287;
            let write_at_current = is_pwritev2 && offset == -1;
            // pwritev2's RWF_* flags: any bit outside RWF_SUPPORTED is rejected by
            // Linux's kiocb_set_rw_flags() with EOPNOTSUPP (pwritev202 passes
            // flag=-1 and expects EOPNOTSUPP, NOT EINVAL). RWF_NOWAIT on our
            // buffered host backing likewise cannot be honored → EOPNOTSUPP. The
            // known-but-advisory bits (HIPRI/DSYNC/SYNC/APPEND) are accepted.
            if is_pwritev2
                && rwf
                    & !(crate::linux_abi::LINUX_RWF_SUPPORTED
                        & !crate::linux_abi::LINUX_RWF_NOWAIT)
                    != 0
            {
                return Ok(DispatchOutcome::errno(LINUX_EOPNOTSUPP));
            }
            let io_lease = open_file
                .as_ref()
                .and_then(|file| file.description.retain_fd_lease());
            let target = WriteTarget {
                fd,
                tid,
                thread: cx.kernel.thread().key(),
                open_file,
                slot_authority,
                io_lease,
                stdio_was_closed: this.stdio_is_closed(fd),
            };
            let iovecs = match read_iovecs_from(&*cx.memory, iov, iovcnt, Vec::with_capacity(iovcnt), 0)? {
                ReadIovecsOutcome::Ready(iovecs) => iovecs,
                ReadIovecsOutcome::Suspended {
                    iovecs,
                    total,
                    suspension,
                } => {
                    return Ok(this.suspend_write_copy_in(
                        target,
                        OwnedCopyInOperation::Pwritev {
                            offset,
                            write_at_current,
                            phase: PwritevCopyInPhase::Iovecs {
                                iov_addr: iov,
                                iovcnt,
                                iovecs,
                                total,
                            },
                        },
                        *suspension,
                    ));
                }
            };
            this.pwritev_from_iovecs(cx, target, iovecs, offset, write_at_current)
        }

        fn write_dispatch(this, cx, fd: Fd, buf: GuestPtr, count: u64) {
            let fd = fd.0;
            let (open_file, slot_authority) = this.open_file_with_authority(fd).unzip();

            // A delegated file's forwarded operation is served on the host
            // against the delegated object, with the code EL1 runs; the object
            // stays delegated. Only what that cannot serve exactly falls
            // through to the path below, whose accessor recalls first.
            if let Some(ref delegated) = open_file
                && delegated.description.delegation_handle() != 0
                && let Some(outcome) = crate::el1_delegation::serve_on_host(
                    cx.kernel,
                    &delegated.description,
                    64,
                    [buf.raw(), count, 0],
                    &mut *cx.memory,
                )
            {
                return Ok(outcome);
            }

            if let Some(ref of) = open_file {
                let common = of.description.common();
                // An O_PATH descriptor is not open for I/O (open13 → EBADF).
                if LinuxOpenFlags::from_bits_truncate(common.status_flags()).contains(LinuxOpenFlags::PATH) {
                    return Ok(DispatchOutcome::errno(LINUX_EBADF));
                }
                if of.is_io_uring_backing() {
                    return Ok(DispatchOutcome::errno(LINUX_EINVAL));
                }
                // memfd_secret: no file write method → EINVAL (memfdsecret probe).
                if common.secretmem() {
                    return Ok(DispatchOutcome::errno(LINUX_EINVAL));
                }
            }
            let is_potential_tty = is_stdio_fd(fd) || open_file.as_ref().is_some_and(|of| of.is_pty());
            if is_potential_tty
                && this.fd_is_controlling_tty(cx.kernel, fd)
                && cx.kernel.kernel().tty_caller_is_background(cx.kernel)
            {
                let host_fd_opt = match this.pty_info(fd) {
                    Some((_, host_fd)) => Some(host_fd),
                    None if is_stdio_fd(fd) && !this.stdio_is_closed(fd) => Some(fd),
                    _ => None,
                };
                let tostop = if let Some(hfd) = host_fd_opt {
                    let mut termios: libc::termios = unsafe { std::mem::zeroed() };
                    let rc = unsafe { libc::tcgetattr(hfd, &mut termios) };
                    rc == 0 && (termios.c_lflag & libc::TOSTOP) != 0
                } else {
                    false
                };
                if tostop {
                    let tid = Self::ctx_tid(cx);
                    let ign_ttou = this.signal_is_ignored(cx.kernel, crate::linux_abi::LINUX_SIGTTOU);
                    let blk_ttou = this.signal_blocked(cx.kernel, tid, crate::linux_abi::LINUX_SIGTTOU);
                    if !ign_ttou && !blk_ttou {
                        let orphaned = cx.kernel.kernel().caller_process_group_is_orphaned(cx.kernel);
                        if orphaned {
                            return Ok(DispatchOutcome::errno(carrick_abi::LINUX_EIO));
                        }
                        if let Ok(signal) = crate::kernel::LinuxSignal::for_signal_number(crate::linux_abi::LINUX_SIGTTOU) {
                            cx.kernel.kernel().post_signal_to_process_group(
                                cx.kernel.container().id(),
                                cx.kernel.task().process_group(),
                                signal,
                            );
                        }
                        return Ok(DispatchOutcome::errno(LINUX_EINTR));
                    }
                }
            }
            let address = buf.0;
            let length =
                usize::try_from(count).map_err(|_| DispatchError::LengthTooLarge(count))?;
            let tid = Self::ctx_tid(cx);

            const STACK_WRITE_LIMIT: usize = 4096;
            let mut stack_buf = [0u8; STACK_WRITE_LIMIT];
            let heap_buf;
            // A large contiguous source is admitted once: the admission
            // retains its exact backing until this handler returns, so a
            // sibling's unmap cannot recycle the frame under the host call.
            // A host file writes straight from it through raw pointers. Every
            // other consumer (pipes, eventfds, overlay files, ...) takes a
            // private copy, because a Rust slice must never view guest memory
            // that other vCPUs may write.
            let direct = if length > STACK_WRITE_LIMIT {
                (*cx.memory).host_read(address, length)
            } else {
                None
            };
            let zero_copy_host_file = direct.is_some()
                && open_file.as_ref().is_some_and(|of| {
                    of.description
                        .inspect_kind(|open| matches!(open, OpenDescription::HostFile { .. }))
                        .unwrap_or(false)
                });
            let io_lease = open_file
                .as_ref()
                .and_then(|file| file.description.retain_fd_lease());
            let target = WriteTarget {
                fd,
                tid,
                thread: cx.kernel.thread().key(),
                open_file,
                slot_authority,
                io_lease,
                stdio_was_closed: this.stdio_is_closed(fd),
            };
            let bytes: &[u8] = if length == 0 || zero_copy_host_file {
                &[]
            } else if let Some(read) = &direct {
                let mut staged = vec![0_u8; length];
                read.copy_into(&mut staged);
                heap_buf = staged;
                &heap_buf
            } else if length <= STACK_WRITE_LIMIT {
                match (*cx.memory).read_into(address, &mut stack_buf[..length]) {
                    Ok(()) => &stack_buf[..length],
                    Err(MemoryError::ReadSuspended(suspension)) => {
                        return Ok(this.suspend_write_copy_in(
                            target,
                            OwnedCopyInOperation::Write { length },
                            *suspension,
                        ));
                    }
                    Err(MemoryError::OutOfBounds { .. }) => {
                        match (*cx.memory).read_bytes_prefix(address, length) {
                            Ok(prefix) if !prefix.is_empty() => {
                                heap_buf = prefix;
                                &heap_buf
                            }
                            Err(MemoryError::ReadSuspended(suspension)) => {
                                return Ok(this.suspend_write_copy_in(
                                    target,
                                    OwnedCopyInOperation::Write { length },
                                    *suspension,
                                ));
                            }
                            _ => return Ok(DispatchOutcome::errno(LINUX_EFAULT)),
                        }
                    }
                    Err(_) => return Ok(DispatchOutcome::errno(LINUX_EFAULT)),
                }
            } else {
                match (*cx.memory).read_bytes_prefix(address, length) {
                    Ok(v) => {
                        heap_buf = v;
                        &heap_buf
                    }
                    Err(MemoryError::ReadSuspended(suspension)) => {
                        return Ok(this.suspend_write_copy_in(
                            target,
                            OwnedCopyInOperation::Write { length },
                            *suspension,
                        ));
                    }
                    Err(_) => return Ok(DispatchOutcome::errno(LINUX_EFAULT)),
                }
            };
            let WriteTarget {
                open_file,
                slot_authority,
                io_lease,
                stdio_was_closed,
                ..
            } = target;
            this.write(
                cx, fd, length, tid, open_file, slot_authority, direct,
                zero_copy_host_file, bytes, io_lease, stdio_was_closed,
            )

        }

        fn writev_dispatch(this, cx, fd: Fd, iov: GuestPtr, vlen: u64) {
            let fd = fd.0;
            let tid = Self::ctx_tid(cx);
            let (open_file, slot_authority) = this.open_file_with_authority(fd).unzip();
            // memfd_secret: no file write method → EINVAL (memfdsecret probe).
            if open_file
                .as_ref()
                .is_some_and(|of| of.description.common().secretmem())
            {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            }
            let iov = iov.0;
            let iovcnt =
                usize::try_from(vlen).map_err(|_| DispatchError::LengthTooLarge(vlen))?;
            if iovcnt > LINUX_IOV_MAX {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            }
            let stdio_was_closed = this.stdio_is_closed(fd);
            let nonblocking = open_file.as_ref().is_some_and(|of| {
                LinuxOpenFlags::from_bits_truncate(of.description.common().status_flags())
                    .contains(LinuxOpenFlags::NONBLOCK)
            });
            let io_lease = open_file
                .as_ref()
                .and_then(|file| file.description.retain_fd_lease());
            let target = WriteTarget {
                fd,
                tid,
                thread: cx.kernel.thread().key(),
                open_file,
                slot_authority,
                io_lease,
                stdio_was_closed,
            };
            let iovecs = match read_iovecs_from(&*cx.memory, iov, iovcnt, Vec::with_capacity(iovcnt), 0)? {
                ReadIovecsOutcome::Ready(iovecs) => iovecs,
                ReadIovecsOutcome::Suspended {
                    iovecs,
                    total,
                    suspension,
                } => {
                    return Ok(this.suspend_write_copy_in(
                        target,
                        OwnedCopyInOperation::Writev(WritevCopyInState {
                            iovecs,
                            nonblocking,
                            phase: WritevCopyInPhase::Iovecs {
                                iov_addr: iov,
                                iovcnt,
                                total,
                            },
                        }),
                        *suspension,
                    ));
                }
            };
            this.writev_from_iovecs(cx, target, iovecs, nonblocking)
        }

    }

    fn pwritev_from_iovecs<M: CurrentMmMemory>(
        &self,
        cx: &mut SyscallCtx<'_, M>,
        target: WriteTarget,
        iovecs: Vec<LinuxIovec>,
        offset: i64,
        write_at_current: bool,
    ) -> Result<DispatchOutcome, DispatchError> {
        if offset < 0 && !write_at_current {
            return Ok(DispatchOutcome::errno(LINUX_EINVAL));
        }
        let payloads = match prepare_pwritev_payloads(&*cx.memory, &iovecs) {
            Ok(PwritevPrepareOutcome::Ready(payloads)) => payloads,
            Ok(PwritevPrepareOutcome::Suspended {
                staged_iovecs,
                next_iovec,
                suspension,
            }) => {
                return Ok(self.suspend_write_copy_in(
                    target,
                    OwnedCopyInOperation::Pwritev {
                        offset,
                        write_at_current,
                        phase: PwritevCopyInPhase::Payloads {
                            iovecs,
                            staged_iovecs,
                            next_iovec,
                        },
                    },
                    *suspension,
                ));
            }
            Err(errno) => return Ok(DispatchOutcome::errno(errno)),
        };
        self.pwritev(cx, target, iovecs, payloads, offset, write_at_current)
    }

    fn writev_from_iovecs<M: CurrentMmMemory>(
        &self,
        cx: &mut SyscallCtx<'_, M>,
        target: WriteTarget,
        iovecs: Vec<LinuxIovec>,
        nonblocking: bool,
    ) -> Result<DispatchOutcome, DispatchError> {
        // A stdio fd the guest explicitly closed (and did not reopen) is
        // genuinely closed: writev is EBADF, not a host-stream/buffer write.
        if target.stdio_was_closed {
            return Ok(DispatchOutcome::errno(LINUX_EBADF));
        }

        // eventfd's legacy vector write is one scalar counter operation
        // per iovec, including invalid zero/short segments. It is not a
        // concatenated byte stream. Reuse the scalar object and owned wait.
        if let Some(ref file) = target.open_file {
            let state = file
                .description
                .inspect_kind(|open| match open {
                    OpenDescription::EventFd { state, .. } => Some(Arc::clone(state)),
                    _ => None,
                })
                .flatten();
            if let Some(state) = state {
                let length = iovecs
                    .iter()
                    .try_fold(0u64, |n, i| n.checked_add(i.iov_len).ok_or(LINUX_EINVAL))?;
                if length == 0 {
                    return Ok(DispatchOutcome::Returned { value: 0 });
                }
                return self.writev_eventfd_from(cx, target, iovecs, nonblocking, state, 0, 0);
            }
        }

        if let Some(ref open_file) = target.open_file
            && cx.can_host_wait()
        {
            super::resources::stage_io_rearm(
                cx.kernel,
                crate::dispatch::net::IoRearm::write(Some(Arc::clone(&open_file.description))),
            )?;
        }

        if self.has_bounded_host_writev_target(cx, target.open_file.as_ref())?
            && let Some(outcome) =
                super::gather_bounded_iovec_bytes_from(&*cx.memory, &iovecs, 0, Vec::new())?
        {
            match outcome {
                super::GatheredIovecOutcome::Ready(GatheredIovecBytes { bytes, faulted }) => {
                    return self.complete_bounded_host_writev(
                        cx,
                        &target,
                        nonblocking,
                        bytes,
                        faulted,
                    );
                }
                super::GatheredIovecOutcome::Suspended {
                    bytes: gathered,
                    next_iovec,
                    suspension,
                } => {
                    return Ok(self.suspend_write_copy_in(
                        target,
                        OwnedCopyInOperation::Writev(WritevCopyInState {
                            iovecs,
                            nonblocking,
                            phase: WritevCopyInPhase::BoundedGather {
                                gathered,
                                next_iovec,
                            },
                        }),
                        *suspension,
                    ));
                }
            }
        }

        self.writev(cx, target, iovecs, nonblocking, 0, 0, None)
    }

    fn pwrite64_from_task<M: CurrentMmMemory>(
        &self,
        cx: &mut SyscallCtx<'_, M>,
        target: WriteTarget,
        bytes: Vec<u8>,
        length: usize,
        offset: i64,
    ) -> Result<DispatchOutcome, DispatchError> {
        if is_stdio_fd(target.fd) {
            return Ok(DispatchOutcome::errno(LINUX_ESPIPE));
        }
        let Some(open_file) = target.open_file else {
            return Ok(DispatchOutcome::errno(LINUX_EBADF));
        };
        if cx.can_host_wait() {
            super::resources::stage_io_rearm(
                cx.kernel,
                crate::dispatch::net::IoRearm::write(Some(Arc::clone(&open_file.description))),
            )?;
        }
        self.pwrite64(
            HostFileWriter::Task {
                cx,
                tid: target.tid,
                slot_authority: target.slot_authority,
            },
            &open_file.description,
            bytes,
            length,
            offset,
        )
    }

    fn pwrite64<M: CurrentMmMemory>(
        &self,
        mut writer: HostFileWriter<'_, '_, M>,
        description: &Arc<crate::kernel::FileDescription>,
        bytes: Vec<u8>,
        length: usize,
        offset: i64,
    ) -> Result<DispatchOutcome, DispatchError> {
        let Some(open) = crate::kernel::FileDescription::write_for_io(description) else {
            return Ok(DispatchOutcome::errno(LINUX_EBADF));
        };
        // An O_APPEND fd forces EVERY write to EOF, ignoring the supplied
        // offset (pwrite04). macOS pwrite() on an O_APPEND fd returns EINVAL,
        // so seek-to-end then write() instead (matching the plain write()
        // append path).
        let is_append = LinuxOpenFlags::from_bits_truncate(description.common().status_flags())
            .contains(LinuxOpenFlags::APPEND);
        if let OpenDescription::SyntheticDevice { kind, .. } = &*open {
            match kind {
                carrick_vfs::SyntheticDeviceKind::Full => {
                    return Ok(DispatchOutcome::errno(LINUX_ENOSPC));
                }
                _ => {
                    return Ok(DispatchOutcome::returned_len_or_errno(length));
                }
            }
        }
        // Real host file: positional write via libc::pwrite (visible
        // across fork; kernel offset untouched).
        if matches!(&*open, OpenDescription::HostFile { .. }) {
            let outcome = {
                let Some(host_io) = HostFileIo::from_read(&open) else {
                    return Ok(DispatchOutcome::errno(LINUX_EBADF));
                };
                if !host_io.is_writable() {
                    return Ok(DispatchOutcome::errno(LINUX_EBADF));
                };
                // The host write goes through the size door inside
                // `write_host_pipe_owned_at` (#2975 r36).
                let raw_fd = host_io.raw();
                let old_len = if !is_append {
                    let mut st: libc::stat = unsafe { core::mem::zeroed() };
                    if unsafe { libc::fstat(raw_fd, &mut st) } == 0 {
                        Some(st.st_size as u64)
                    } else {
                        None
                    }
                } else {
                    None
                };
                let (tid, authority, host_wait_runner): (
                    _,
                    crate::dispatch::io_pipe::HostPipeAuthority,
                    _,
                ) = match &mut writer {
                    HostFileWriter::Task {
                        cx,
                        tid,
                        slot_authority,
                    } => {
                        let Some(slot) = *slot_authority else {
                            return Ok(DispatchOutcome::errno(LINUX_EBADF));
                        };
                        (
                            *tid,
                            WaitFdAuthority::logical(slot).into(),
                            self.host_wait_runner_for_ctx(cx),
                        )
                    }
                    HostFileWriter::Carrier(_) => (
                        crate::thread::ThreadId::NONE,
                        WaitFdAuthority::internal(InternalWaitKind::HostReadiness).into(),
                        None,
                    ),
                };
                let host_wait_ref = host_wait_runner.as_ref().map(|r| r as &dyn HostWaitRunner);
                let outcome = write_host_pipe_owned_at(
                    bytes,
                    offset,
                    HostPipeWriteTarget::new(
                        raw_fd,
                        None,
                        false,
                        HostWriteKind::RegularFile,
                        tid,
                        authority,
                        self.cross.host_signal(),
                    )
                    .with_append(is_append)
                    .with_host_wait(host_wait_ref),
                )?;
                if let DispatchOutcome::Returned { value } = outcome
                    && value > 0
                {
                    if let Some(old_len) = old_len {
                        punch_unwritten_host_blocks(raw_fd, old_len, offset as u64)?;
                    }
                    self.invalidate_dentry_host_fd(raw_fd);
                    let write_offset = if is_append {
                        let mut st: libc::stat = unsafe { core::mem::zeroed() };
                        if unsafe { libc::fstat(raw_fd, &mut st) } == 0 {
                            (st.st_size as u64).saturating_sub(value as u64)
                        } else {
                            offset as u64
                        }
                    } else {
                        offset as u64
                    };
                    self.fs.record_host_sparse_write(
                        host_io.host_fd_ref(),
                        write_offset,
                        value as usize,
                    );
                }
                outcome
            };
            return Ok(outcome);
        }
        // In-memory File (memfd / O_TMPFILE fallback): positional write into
        // the cached contents, honoring memfd write/grow seals. Previously an
        // unconditional EBADF (memfd_create01 CHECK_MFD_*_BY_WRITE pwrites).
        let is_inmem_file = matches!(
            &*open,
            OpenDescription::File { .. } | OpenDescription::InMemoryFile { .. }
        );
        drop(open);
        if is_inmem_file {
            let _materialized_resize = self.lock_materialized_file_write(description);
            let Some(mut open) = crate::kernel::FileDescription::write_for_io(description) else {
                return Ok(DispatchOutcome::errno(LINUX_EBADF));
            };
            if let OpenDescription::InMemoryFile {
                path,
                contents,
                writable,
                max_size,
                ..
            } = &mut *open
            {
                if !*writable {
                    return Ok(DispatchOutcome::errno(LINUX_EBADF));
                }
                let mut data = contents.write();
                let write_at = if is_append {
                    data.len()
                } else {
                    offset as usize
                };
                let end = match write_at.checked_add(bytes.len()) {
                    Some(e) => e,
                    None => return Ok(DispatchOutcome::errno(LINUX_EFBIG)),
                };
                if end > *max_size {
                    return Ok(DispatchOutcome::errno(LINUX_EFBIG));
                }
                if data.write_range(write_at, &bytes).is_err() {
                    return Ok(DispatchOutcome::errno(LINUX_EFBIG));
                }
                self.fs.rootfs_vfs.notify_inode_changed(path, None);
                return Ok(DispatchOutcome::returned_len_or_errno(bytes.len()));
            }
            if let OpenDescription::File { contents, .. } = &mut *open {
                let cur_len = match contents.len() {
                    Ok(l) => l as usize,
                    Err(errno) => return Ok(DispatchOutcome::errno(errno)),
                };
                let write_at = if is_append { cur_len } else { offset as usize };
                if let Err(errno) = memfd_seal_write_check(
                    description.common().seals(),
                    write_at,
                    bytes.len(),
                    cur_len,
                ) {
                    return Ok(DispatchOutcome::errno(errno));
                }
                let written = match commit_bytes_at_offset(
                    &mut open,
                    write_at as u64,
                    &bytes,
                    Some(&self.fs.rootfs_vfs),
                ) {
                    Ok(n) => n,
                    Err(errno) => return Ok(DispatchOutcome::errno(errno)),
                };
                let outcome = DispatchOutcome::returned_len_or_errno(written);
                return Ok(outcome);
            }
            return Ok(DispatchOutcome::errno(LINUX_EBADF));
        }
        let Some(open) = crate::kernel::FileDescription::inspect(description) else {
            return Ok(DispatchOutcome::errno(LINUX_EBADF));
        };
        let errno = match &*open {
            OpenDescription::Closed { .. }
            | OpenDescription::File { .. }
            | OpenDescription::InMemoryFile { .. }
            | OpenDescription::SyntheticFile { .. }
            | OpenDescription::ProcExecutable { .. } => LINUX_EBADF,
            OpenDescription::HostFile { writable, .. } if !*writable => LINUX_EBADF,
            OpenDescription::HostFile { .. } => LINUX_EINVAL,
            OpenDescription::Directory { .. } => LINUX_EISDIR,
            // A pipe end is ESPIPE for pwrite/pread regardless of its
            // direction: Linux refuses positional I/O on an unseekable
            // description before it looks at the open mode (oracle line
            // `pwrite_pipe_read_end_espipe` in `pipeextra`).
            OpenDescription::PipeReader { .. }
            | OpenDescription::PipeWriter { .. }
            | OpenDescription::HostPipe { .. }
            | OpenDescription::EventFd { .. }
            | OpenDescription::TimerFd { .. }
            | OpenDescription::HostSocket { .. }
            | OpenDescription::SignalFd { .. }
            | OpenDescription::PerfEvent { .. }
            | OpenDescription::FsContext { .. }
            | OpenDescription::Mqueue { .. }
            | OpenDescription::BpfMap { .. }
            | OpenDescription::BpfProg { .. }
            | OpenDescription::Netlink { .. }
            | OpenDescription::Epoll { .. }
            | OpenDescription::Pidfd { .. }
            | OpenDescription::Inotify { .. }
            | OpenDescription::SyntheticDevice { .. }
            | OpenDescription::VirtualConsole { .. }
            | OpenDescription::Fanotify { .. }
            | OpenDescription::InMemorySocket { .. }
            | OpenDescription::Packet { .. } => LINUX_ESPIPE,
        };
        Ok(DispatchOutcome::errno(errno))
    }

    fn pwritev<M: CurrentMmMemory>(
        &self,
        cx: &mut SyscallCtx<'_, M>,
        target: WriteTarget,
        iovecs: Vec<LinuxIovec>,
        payloads: PwritevPayloads,
        offset: i64,
        write_at_current: bool,
    ) -> Result<DispatchOutcome, DispatchError> {
        if is_stdio_fd(target.fd) {
            return Ok(DispatchOutcome::errno(LINUX_ESPIPE));
        }
        let Some(open_file) = target.open_file else {
            return Ok(DispatchOutcome::errno(LINUX_EBADF));
        };
        if cx.can_host_wait() {
            super::resources::stage_io_rearm(
                cx.kernel,
                crate::dispatch::net::IoRearm::write(Some(Arc::clone(&open_file.description))),
            )?;
        }
        let Some(mut open) = crate::kernel::FileDescription::write_for_io(&open_file.description)
        else {
            return Ok(DispatchOutcome::errno(LINUX_EBADF));
        };
        // An O_APPEND fd writes at EOF regardless of the offset, but pwritev
        // (like pwrite) MUST leave the file offset untouched. Save the
        // offset, seek to EOF, then write via writev()/write() (macOS rejects
        // pwritev() on an O_APPEND fd with EINVAL), and restore the offset
        // afterward.
        let is_append =
            LinuxOpenFlags::from_bits_truncate(open_file.description.common().status_flags())
                .contains(LinuxOpenFlags::APPEND);
        if let OpenDescription::SyntheticDevice { kind, .. } = &*open {
            match kind {
                carrick_vfs::SyntheticDeviceKind::Full => {
                    return Ok(DispatchOutcome::errno(LINUX_ENOSPC));
                }
                _ => {
                    let mut total = 0i64;
                    for iov in &iovecs {
                        total += iov.iov_len as i64;
                    }
                    return Ok(DispatchOutcome::Returned { value: total });
                }
            }
        }
        if let OpenDescription::InMemoryFile {
            contents,
            writable,
            offset: current_offset,
            max_size,
            ..
        } = &mut *open
        {
            if !*writable {
                return Ok(DispatchOutcome::errno(LINUX_EBADF));
            }
            let mut data = contents.write();
            let mut cur = if is_append {
                data.len()
            } else if write_at_current {
                *current_offset
            } else {
                offset as usize
            };
            let mut total = 0i64;
            if let PwritevPayloads::Borrowed { reads, .. } = &payloads {
                for read in reads {
                    let len = read.len();
                    if len == 0 {
                        continue;
                    }
                    // Raw copy out of the retained guest source: never a
                    // Rust slice over memory other vCPUs may write.
                    let mut owned = vec![0_u8; len];
                    read.copy_into(&mut owned);
                    let buf = owned.as_slice();
                    let end = match cur.checked_add(len) {
                        Some(e) => e,
                        None => {
                            if total > 0 {
                                break;
                            }
                            return Ok(DispatchOutcome::errno(LINUX_EFBIG));
                        }
                    };
                    if end > *max_size {
                        if total > 0 {
                            break;
                        }
                        return Ok(DispatchOutcome::errno(LINUX_EFBIG));
                    }
                    if data.write_range(cur, buf).is_err() {
                        if total > 0 {
                            break;
                        }
                        return Ok(DispatchOutcome::errno(LINUX_EFBIG));
                    }
                    cur = end;
                    total += len as i64;
                }
            } else if let PwritevPayloads::Staged(staged_iovecs) = &payloads {
                for buf in staged_iovecs {
                    let len = buf.len();
                    if len == 0 {
                        continue;
                    }
                    let end = match cur.checked_add(len) {
                        Some(e) => e,
                        None => {
                            if total > 0 {
                                break;
                            }
                            return Ok(DispatchOutcome::errno(LINUX_EFBIG));
                        }
                    };
                    if end > *max_size {
                        if total > 0 {
                            break;
                        }
                        return Ok(DispatchOutcome::errno(LINUX_EFBIG));
                    }
                    if data.write_range(cur, buf).is_err() {
                        if total > 0 {
                            break;
                        }
                        return Ok(DispatchOutcome::errno(LINUX_EFBIG));
                    }
                    cur = end;
                    total += len as i64;
                }
            }
            drop(data);
            if write_at_current {
                *current_offset = cur;
            }
            return Ok(DispatchOutcome::Returned { value: total });
        }
        if matches!(&*open, OpenDescription::HostFile { .. }) {
            let (hfd, host_fd_owner, is_append, at_current) = {
                let Some(host_io) = HostFileIo::from_read(&open) else {
                    return Ok(DispatchOutcome::errno(LINUX_EBADF));
                };
                if !host_io.is_writable() {
                    return Ok(DispatchOutcome::errno(LINUX_EBADF));
                }
                let hfd = host_io.raw();
                let host_fd_owner = host_io.host_fd_ref().clone();
                let at_current = write_at_current || is_append;
                if at_current {
                    host_io.record_sequential_io();
                }
                (hfd, host_fd_owner, is_append, at_current)
            };
            let old_len = if !at_current {
                let mut st: libc::stat = unsafe { core::mem::zeroed() };
                if unsafe { libc::fstat(hfd, &mut st) } == 0 {
                    Some(st.st_size as u64)
                } else {
                    None
                }
            } else {
                None
            };
            let saved_offset = is_append.then(|| unsafe { libc::lseek(hfd, 0, libc::SEEK_CUR) });
            if is_append {
                unsafe { libc::lseek(hfd, 0, libc::SEEK_END) };
            }
            let restore_offset = |saved: Option<i64>| {
                if let Some(s) = saved
                    && s >= 0
                {
                    unsafe { libc::lseek(hfd, s, libc::SEEK_SET) };
                }
            };
            let host_wait_runner = self.host_wait_runner_for_ctx(cx);
            let host_wait_ref = host_wait_runner.as_ref().map(|r| r as &dyn HostWaitRunner);
            if let PwritevPayloads::Borrowed {
                iovecs: borrowed_iovecs,
                reads: _retained,
            } = &payloads
            {
                if borrowed_iovecs.is_empty() {
                    return Ok(DispatchOutcome::Returned { value: 0 });
                }
                let iovcnt = i32::try_from(borrowed_iovecs.len()).map_err(|_| LINUX_EINVAL)?;
                // The host call's result and errno, read inside the host
                // operation before the CPU is reclaimed (a reclaim makes host
                // calls of its own).
                let mut n: Result<isize, LinuxErrno> = Ok(0);
                // The size door is taken inside the host operation, after
                // the CPU and MM are lent and released before they are
                // reclaimed: the registry is never held across the host-wait
                // handoff (#2975 r36 P0 2).
                let mut write = || {
                    n = carrick_vfs::host_size::write_admitted(
                        std::os::fd::AsFd::as_fd(&host_fd_owner),
                        |_| unsafe {
                            if at_current {
                                libc::writev(hfd, borrowed_iovecs.as_ptr(), iovcnt)
                            } else {
                                libc::pwritev(
                                    hfd,
                                    borrowed_iovecs.as_ptr(),
                                    iovcnt,
                                    offset as libc::off_t,
                                )
                            }
                        },
                    )
                    .host_syscall_errno();
                };
                // Retained HostRead owners stay live while the caller
                // releases its execution capacity for the host syscall.
                let result = if let Some(runner) = host_wait_ref {
                    runner.run_with_host_wait(&mut write)
                } else {
                    write();
                    Ok(())
                };
                restore_offset(saved_offset);
                result?;
                let n = n?;
                if n > 0 {
                    if let Some(old_len) = old_len {
                        punch_unwritten_host_blocks(hfd, old_len, offset as u64)?;
                    }
                    self.invalidate_dentry_host_fd(hfd);
                }
                return Ok(DispatchOutcome::returned_isize_or_errno(n));
            }
            let Some(wait_authority) = target.slot_authority.map(WaitFdAuthority::logical) else {
                return Ok(DispatchOutcome::errno(LINUX_EBADF));
            };
            let mut total = 0i64;
            let mut cur = offset;
            let PwritevPayloads::Staged(staged_iovecs) = &payloads else {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            };
            for buf in staged_iovecs {
                if buf.is_empty() {
                    continue;
                }
                let len = buf.len();
                let pipe_target = HostPipeWriteTarget::new(
                    hfd,
                    None,
                    false,
                    HostWriteKind::RegularFile,
                    target.tid,
                    wait_authority.clone(),
                    self.cross.host_signal(),
                )
                .with_append(is_append)
                .with_host_wait(host_wait_ref);
                let outcome = if at_current {
                    write_host_pipe(buf, pipe_target)?
                } else {
                    write_host_pipe_at(buf, cur, pipe_target)?
                };
                match outcome {
                    DispatchOutcome::Returned { value } => {
                        total += value;
                        cur += value;
                        if (value as usize) < len {
                            break;
                        }
                    }
                    DispatchOutcome::Errno { errno } => {
                        restore_offset(saved_offset);
                        return Ok(DispatchOutcome::errno(errno));
                    }
                    other => {
                        restore_offset(saved_offset);
                        return Ok(other);
                    }
                }
            }
            restore_offset(saved_offset);
            if total > 0 {
                if let Some(old_len) = old_len {
                    punch_unwritten_host_blocks(hfd, old_len, offset as u64)?;
                }
                self.invalidate_dentry_host_fd(hfd);
            }
            return Ok(DispatchOutcome::Returned { value: total });
        }
        let errno = match &*open {
            OpenDescription::Closed { .. }
            | OpenDescription::File { .. }
            | OpenDescription::InMemoryFile { .. }
            | OpenDescription::SyntheticFile { .. }
            | OpenDescription::ProcExecutable { .. } => LINUX_EBADF,
            OpenDescription::HostFile { writable, .. } if !*writable => LINUX_EBADF,
            OpenDescription::HostFile { .. } => LINUX_EINVAL,
            OpenDescription::Directory { .. } => LINUX_EISDIR,
            // Same rule as `pwrite64`: any pipe end is ESPIPE for positional
            // I/O (oracle `pipeblockedge` line `pwritev2_pipe_espipe`).
            OpenDescription::PipeReader { .. }
            | OpenDescription::PipeWriter { .. }
            | OpenDescription::HostPipe { .. }
            | OpenDescription::EventFd { .. }
            | OpenDescription::TimerFd { .. }
            | OpenDescription::HostSocket { .. }
            | OpenDescription::SignalFd { .. }
            | OpenDescription::PerfEvent { .. }
            | OpenDescription::FsContext { .. }
            | OpenDescription::Mqueue { .. }
            | OpenDescription::BpfMap { .. }
            | OpenDescription::BpfProg { .. }
            | OpenDescription::Netlink { .. }
            | OpenDescription::Epoll { .. }
            | OpenDescription::Pidfd { .. }
            | OpenDescription::Inotify { .. }
            | OpenDescription::SyntheticDevice { .. }
            | OpenDescription::VirtualConsole { .. }
            | OpenDescription::Fanotify { .. }
            | OpenDescription::InMemorySocket { .. }
            | OpenDescription::Packet { .. } => LINUX_ESPIPE,
        };
        Ok(DispatchOutcome::errno(errno))
    }

    fn resume_writev_copy_in<M: CurrentMmMemory>(
        &self,
        cx: &mut SyscallCtx<'_, M>,
        target: WriteTarget,
        state: WritevCopyInState,
        bytes: Vec<u8>,
    ) -> Result<DispatchOutcome, DispatchError> {
        let WritevCopyInState {
            mut iovecs,
            nonblocking,
            phase,
        } = state;
        match phase {
            WritevCopyInPhase::Iovecs {
                iov_addr,
                iovcnt,
                mut total,
            } => {
                if let Err(errno) = push_resumed_iovec(&bytes, &mut iovecs, &mut total) {
                    return Ok(DispatchOutcome::errno(errno));
                }
                let iovecs = match read_iovecs_from(&*cx.memory, iov_addr, iovcnt, iovecs, total)? {
                    ReadIovecsOutcome::Ready(iovecs) => iovecs,
                    ReadIovecsOutcome::Suspended {
                        iovecs,
                        total,
                        suspension,
                    } => {
                        return Ok(self.suspend_write_copy_in(
                            target,
                            OwnedCopyInOperation::Writev(WritevCopyInState {
                                iovecs,
                                nonblocking,
                                phase: WritevCopyInPhase::Iovecs {
                                    iov_addr,
                                    iovcnt,
                                    total,
                                },
                            }),
                            *suspension,
                        ));
                    }
                };
                self.writev_from_iovecs(cx, target, iovecs, nonblocking)
            }
            WritevCopyInPhase::EventFd {
                state,
                index,
                total,
            } => {
                if bytes.len() != 8 {
                    return Ok(if total == 0 {
                        DispatchOutcome::errno(LINUX_EFAULT)
                    } else {
                        DispatchOutcome::returned_len_or_errno(total)
                    });
                }
                self.apply_writev_eventfd_segment(
                    cx,
                    target,
                    iovecs,
                    nonblocking,
                    state,
                    index,
                    total,
                    bytes,
                )
            }
            WritevCopyInPhase::EventFdTail {
                state,
                first_value,
                mut tail,
                next_iovec,
                total,
            } => {
                if bytes.len() != 8 {
                    let Some(lease) = target
                        .io_lease
                        .or_else(|| target.open_file.as_ref()?.description.retain_fd_lease())
                    else {
                        return Ok(DispatchOutcome::errno(LINUX_EBADF));
                    };
                    return Ok(DispatchOutcome::BlockingWrite(
                        BlockingWrite::eventfd(state, lease, first_value, target.tid)
                            .with_writev_tail(tail, total),
                    ));
                }
                tail.extend_from_slice(&bytes);
                self.stage_writev_eventfd_tail_from(
                    cx,
                    target,
                    iovecs,
                    nonblocking,
                    state,
                    first_value,
                    tail,
                    next_iovec,
                    total,
                )
            }
            WritevCopyInPhase::BoundedGather {
                mut gathered,
                next_iovec,
            } => {
                let expected_len = usize::try_from(iovecs[next_iovec - 1].iov_len)
                    .map_err(|_| DispatchError::LengthTooLarge(iovecs[next_iovec - 1].iov_len))?;
                gathered.extend_from_slice(&bytes);
                if bytes.len() < expected_len {
                    let faulted = gathered.is_empty();
                    return self.complete_bounded_host_writev(
                        cx,
                        &target,
                        nonblocking,
                        gathered,
                        faulted,
                    );
                }
                match super::gather_bounded_iovec_bytes_from(
                    &*cx.memory,
                    &iovecs,
                    next_iovec,
                    gathered,
                )? {
                    Some(super::GatheredIovecOutcome::Ready(GatheredIovecBytes {
                        bytes,
                        faulted,
                    })) => {
                        self.complete_bounded_host_writev(cx, &target, nonblocking, bytes, faulted)
                    }
                    Some(super::GatheredIovecOutcome::Suspended {
                        bytes: gathered,
                        next_iovec,
                        suspension,
                    }) => Ok(self.suspend_write_copy_in(
                        target,
                        OwnedCopyInOperation::Writev(WritevCopyInState {
                            iovecs,
                            nonblocking,
                            phase: WritevCopyInPhase::BoundedGather {
                                gathered,
                                next_iovec,
                            },
                        }),
                        *suspension,
                    )),
                    None => Err(DispatchError::Errno(LINUX_EINVAL)),
                }
            }
            WritevCopyInPhase::PerIovec { iovec_index, total } => {
                if bytes.is_empty() {
                    if total > 0 {
                        return Ok(DispatchOutcome::returned_len_or_errno(total));
                    }
                    return Ok(DispatchOutcome::errno(LINUX_EFAULT));
                }
                self.writev(
                    cx,
                    target,
                    iovecs,
                    nonblocking,
                    iovec_index,
                    total,
                    Some(bytes),
                )
            }
            WritevCopyInPhase::BlockingWriteTail {
                write,
                current_iovec_len,
                mut tail,
                next_iovec,
                total,
            } => {
                let expected_len = usize::try_from(iovecs[next_iovec - 1].iov_len)
                    .map_err(|_| DispatchError::LengthTooLarge(iovecs[next_iovec - 1].iov_len))?;
                if bytes.len() < expected_len {
                    let boundary = writev_pipe_fault_boundary(total, current_iovec_len, tail.len());
                    let write = match &write.target {
                        crate::dispatch::outcome::BlockingWriteTarget::InMemoryPipe(_) => {
                            write.with_in_memory_pipe_writev_boundary(tail, total, boundary)
                        }
                        crate::dispatch::outcome::BlockingWriteTarget::Host(_) => {
                            write.with_writev_tail(tail, total)
                        }
                        crate::dispatch::outcome::BlockingWriteTarget::EventFd(_) => write,
                    };
                    return Ok(DispatchOutcome::BlockingWrite(write));
                }
                tail.extend_from_slice(&bytes);
                self.stage_writev_blocking_tail_from(
                    cx,
                    target,
                    iovecs,
                    nonblocking,
                    write,
                    current_iovec_len,
                    tail,
                    next_iovec,
                    total,
                )
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn writev_eventfd_from<M: CurrentMmMemory>(
        &self,
        cx: &mut SyscallCtx<'_, M>,
        target: WriteTarget,
        iovecs: Vec<LinuxIovec>,
        nonblocking: bool,
        state: Arc<EventFdState>,
        start_index: usize,
        mut total: usize,
    ) -> Result<DispatchOutcome, DispatchError> {
        for index in start_index..iovecs.len() {
            let iovec = iovecs[index];
            if iovec.iov_len != 8 {
                return Ok(if total == 0 {
                    DispatchOutcome::errno(LINUX_EINVAL)
                } else {
                    DispatchOutcome::returned_len_or_errno(total)
                });
            }
            let bytes = match cx.memory.read_bytes(iovec.iov_base, 8) {
                Ok(bytes) => bytes,
                Err(MemoryError::ReadSuspended(suspension)) => {
                    return Ok(self.suspend_write_copy_in(
                        target,
                        OwnedCopyInOperation::Writev(WritevCopyInState {
                            iovecs,
                            nonblocking,
                            phase: WritevCopyInPhase::EventFd {
                                state,
                                index,
                                total,
                            },
                        }),
                        *suspension,
                    ));
                }
                Err(_) => {
                    return Ok(if total == 0 {
                        DispatchOutcome::errno(LINUX_EFAULT)
                    } else {
                        DispatchOutcome::returned_len_or_errno(total)
                    });
                }
            };
            let outcome = write_eventfd(self, &bytes, &state);
            match outcome {
                DispatchOutcome::Returned { value: 8 } => total += 8,
                DispatchOutcome::Errno {
                    errno: LINUX_EAGAIN,
                } if !nonblocking => {
                    let first_value = LinuxEventfdValue::read_from_bytes(&bytes)
                        .map_err(|_| LINUX_EINVAL)?
                        .value;
                    return self.stage_writev_eventfd_tail_from(
                        cx,
                        target,
                        iovecs,
                        nonblocking,
                        state,
                        first_value,
                        Vec::new(),
                        index + 1,
                        total,
                    );
                }
                other => {
                    return Ok(if total == 0 {
                        other
                    } else {
                        DispatchOutcome::returned_len_or_errno(total)
                    });
                }
            }
        }
        Ok(DispatchOutcome::returned_len_or_errno(total))
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_writev_eventfd_segment<M: CurrentMmMemory>(
        &self,
        cx: &mut SyscallCtx<'_, M>,
        target: WriteTarget,
        iovecs: Vec<LinuxIovec>,
        nonblocking: bool,
        state: Arc<EventFdState>,
        index: usize,
        mut total: usize,
        bytes: Vec<u8>,
    ) -> Result<DispatchOutcome, DispatchError> {
        let outcome = write_eventfd(self, &bytes, &state);
        match outcome {
            DispatchOutcome::Returned { value: 8 } => {
                total += 8;
                self.writev_eventfd_from(cx, target, iovecs, nonblocking, state, index + 1, total)
            }
            DispatchOutcome::Errno {
                errno: LINUX_EAGAIN,
            } if !nonblocking => {
                let first_value = LinuxEventfdValue::read_from_bytes(&bytes)
                    .map_err(|_| LINUX_EINVAL)?
                    .value;
                self.stage_writev_eventfd_tail_from(
                    cx,
                    target,
                    iovecs,
                    nonblocking,
                    state,
                    first_value,
                    Vec::new(),
                    index + 1,
                    total,
                )
            }
            other => Ok(if total == 0 {
                other
            } else {
                DispatchOutcome::returned_len_or_errno(total)
            }),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn stage_writev_eventfd_tail_from<M: CurrentMmMemory>(
        &self,
        cx: &mut SyscallCtx<'_, M>,
        target: WriteTarget,
        iovecs: Vec<LinuxIovec>,
        nonblocking: bool,
        state: Arc<EventFdState>,
        first_value: u64,
        mut tail: Vec<u8>,
        start_index: usize,
        total: usize,
    ) -> Result<DispatchOutcome, DispatchError> {
        // Capture only complete scalar values through the first error boundary.
        // The parked operation owns the same description and committed prefix.
        for index in start_index..iovecs.len() {
            let next = iovecs[index];
            if next.iov_len != 8 {
                break;
            }
            match cx.memory.read_bytes(next.iov_base, 8) {
                Ok(bytes) => tail.extend_from_slice(&bytes),
                Err(MemoryError::ReadSuspended(suspension)) => {
                    return Ok(self.suspend_write_copy_in(
                        target,
                        OwnedCopyInOperation::Writev(WritevCopyInState {
                            iovecs,
                            nonblocking,
                            phase: WritevCopyInPhase::EventFdTail {
                                state,
                                first_value,
                                tail,
                                next_iovec: index + 1,
                                total,
                            },
                        }),
                        *suspension,
                    ));
                }
                Err(_) => break,
            }
        }
        let Some(lease) = target
            .io_lease
            .or_else(|| target.open_file.as_ref()?.description.retain_fd_lease())
        else {
            return Ok(DispatchOutcome::errno(LINUX_EBADF));
        };
        Ok(DispatchOutcome::BlockingWrite(
            BlockingWrite::eventfd(state, lease, first_value, target.tid)
                .with_writev_tail(tail, total),
        ))
    }

    fn has_bounded_host_writev_target<M: CurrentMmMemory>(
        &self,
        _cx: &SyscallCtx<'_, M>,
        open_file: Option<&OpenFile>,
    ) -> Result<bool, LinuxErrno> {
        let Some(open_file) = open_file else {
            return Ok(false);
        };
        open_file
            .description
            .inspect_kind(|open| match open {
                OpenDescription::HostPipe {
                    is_read_end,
                    pty,
                    bidirectional,
                    ..
                } => {
                    if *is_read_end && pty.is_none() && !*bidirectional {
                        return Err(LINUX_EBADF);
                    }
                    Ok(true)
                }
                OpenDescription::HostSocket { .. } => Ok(true),
                OpenDescription::HostFile { writable, .. } => {
                    if !*writable {
                        return Err(LINUX_EBADF);
                    }
                    Ok(true)
                }
                _ => Ok(false),
            })
            .unwrap_or(Ok(false))
    }

    fn complete_bounded_host_writev<M: CurrentMmMemory>(
        &self,
        cx: &mut SyscallCtx<'_, M>,
        target: &WriteTarget,
        nonblocking: bool,
        bytes: Vec<u8>,
        faulted: bool,
    ) -> Result<DispatchOutcome, DispatchError> {
        struct HostWritevTarget {
            host_fd: i32,
            host_fd_owner: Option<HostFdRef>,
            write_kind: HostWriteKind,
            pipe_state: Option<(i64, usize)>,
            sigpipe_on_epipe: bool,
            append: bool,
            socket_flow: Option<Arc<crate::kernel::UnixFlow>>,
            socket_cred: Option<crate::kernel::SocketPeerCred>,
            is_stream: bool,
        }

        let Some(ref open_file) = target.open_file else {
            return Ok(DispatchOutcome::errno(LINUX_EBADF));
        };
        let Some(host_target_res) = open_file.description.inspect_kind(|open| match open {
            OpenDescription::HostPipe {
                base,
                host_fd,
                is_read_end,
                pipe_id,
                pty,
                bidirectional,
                write_kind,
                ..
            } => {
                if *is_read_end && pty.is_none() && !*bidirectional {
                    return Err(LINUX_EBADF);
                }
                Ok(HostWritevTarget {
                    host_fd: host_fd.raw(),
                    host_fd_owner: Some(host_fd.clone()),
                    write_kind: *write_kind,
                    pipe_state: self.host_pipe_capacity_state(
                        base,
                        *pipe_id,
                        *is_read_end,
                        *bidirectional,
                        host_fd.raw(),
                    ),
                    sigpipe_on_epipe: true,
                    append: false,
                    socket_flow: None,
                    socket_cred: None,
                    is_stream: false,
                })
            }
            OpenDescription::HostSocket { host_fd, type_, .. } => {
                let outbound_flow = open_file.description.common().outbound_flow();
                let creds = self.cred_snapshot();
                let task_id = u32::try_from(cx.kernel.task().key().id.raw()).unwrap_or(0);
                let pid = crate::namespace::pid::ns_self_pid_for(cx.kernel, task_id) as i32;
                let my_cred = crate::kernel::SocketPeerCred {
                    pid: crate::dispatch::abi_args::NsPid(pid),
                    uid: creds.ruid,
                    gid: creds.rgid,
                };
                let is_stream = *type_ == carrick_abi::LINUX_SOCK_STREAM;
                Ok(HostWritevTarget {
                    host_fd: host_fd.raw(),
                    host_fd_owner: Some(host_fd.clone()),
                    write_kind: HostWriteKind::SocketLike,
                    pipe_state: None,
                    sigpipe_on_epipe: false,
                    append: false,
                    socket_flow: outbound_flow,
                    socket_cred: Some(my_cred),
                    is_stream,
                })
            }
            OpenDescription::HostFile {
                host_fd, writable, ..
            } => {
                if !*writable {
                    return Err(LINUX_EBADF);
                }
                Ok(HostWritevTarget {
                    host_fd: host_fd.raw(),
                    host_fd_owner: Some(host_fd.clone()),
                    write_kind: HostWriteKind::RegularFile,
                    pipe_state: None,
                    sigpipe_on_epipe: false,
                    append: LinuxOpenFlags::from_bits_truncate(
                        open_file.description.common().status_flags(),
                    )
                    .contains(LinuxOpenFlags::APPEND),
                    socket_flow: None,
                    socket_cred: None,
                    is_stream: false,
                })
            }
            _ => Err(LINUX_EBADF),
        }) else {
            return Ok(DispatchOutcome::errno(LINUX_EBADF));
        };
        let host_target = match host_target_res {
            Ok(host_target) => host_target,
            Err(errno) => return Ok(DispatchOutcome::errno(errno)),
        };

        if bytes.is_empty() {
            // Nothing transferable: EFAULT only if the emptiness came
            // from an unreadable segment. An all-zero-length list is a
            // legitimate 0-byte write.
            return if faulted {
                Ok(DispatchOutcome::errno(LINUX_EFAULT))
            } else {
                Ok(DispatchOutcome::Returned { value: 0 })
            };
        }
        // A regular-file write goes through the size door inside
        // `write_host_pipe_owned`, around the host call only (#2975 r36).
        if host_target.append {
            unsafe { libc::lseek(host_target.host_fd, 0, libc::SEEK_END) };
        }
        let old_len = if host_target.write_kind == HostWriteKind::RegularFile && !host_target.append
        {
            let pos = unsafe { libc::lseek(host_target.host_fd, 0, libc::SEEK_CUR) };
            if pos >= 0 {
                let mut st: libc::stat = unsafe { core::mem::zeroed() };
                if unsafe { libc::fstat(host_target.host_fd, &mut st) } == 0
                    && (pos as u64) > st.st_size as u64
                {
                    Some((st.st_size as u64, pos as u64))
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };
        let Some(wait_authority) = target.slot_authority.map(WaitFdAuthority::logical) else {
            return Ok(DispatchOutcome::errno(LINUX_EBADF));
        };
        let host_wait_runner = self.host_wait_runner_for_ctx(cx);
        let host_wait_ref = host_wait_runner.as_ref().map(|r| r as &dyn HostWaitRunner);
        if let Some(owner) = host_target.host_fd_owner.as_ref()
            && host_target.write_kind == HostWriteKind::RegularFile
        {
            owner.record_sequential_io();
        }
        let outcome = write_host_pipe_owned(
            bytes,
            HostPipeWriteTarget::new(
                host_target.host_fd,
                host_target.host_fd_owner.clone(),
                nonblocking,
                host_target.write_kind,
                target.tid,
                wait_authority,
                self.cross.host_signal(),
            )
            .with_pipe_state(host_target.pipe_state)
            .with_sigpipe(host_target.sigpipe_on_epipe)
            .with_socket_flow(
                host_target.socket_flow,
                host_target.socket_cred,
                host_target.is_stream,
            )
            .with_host_wait(host_wait_ref),
        )?;
        if let DispatchOutcome::Returned { value } = outcome
            && value > 0
        {
            if let Some((old_len, pos)) = old_len {
                punch_unwritten_host_blocks(host_target.host_fd, old_len, pos)?;
            }
            self.invalidate_dentry_host_fd(host_target.host_fd);
        }
        if host_target.sigpipe_on_epipe {
            Ok(self.raise_sigpipe_on_epipe(cx, outcome))
        } else {
            Ok(outcome)
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn writev<M: CurrentMmMemory>(
        &self,
        cx: &mut SyscallCtx<'_, M>,
        target: WriteTarget,
        iovecs: Vec<LinuxIovec>,
        nonblocking: bool,
        start_index: usize,
        mut total: usize,
        mut pre_read_first_segment: Option<Vec<u8>>,
    ) -> Result<DispatchOutcome, DispatchError> {
        for iovec_index in start_index..iovecs.len() {
            let iovec = iovecs[iovec_index];
            let iov_base = iovec.iov_base;
            let iov_len = usize::try_from(iovec.iov_len)
                .map_err(|_| DispatchError::LengthTooLarge(iovec.iov_len))?;
            // A zero-length iovec is a no-op regardless of its base — Linux
            // never dereferences it, so a {NULL, 0} entry must be skipped,
            // not EFAULTed (LTP writev01 "NULL and zero length iovec").
            if iov_len == 0 {
                continue;
            }
            let bytes = if let Some(resumed_bytes) = pre_read_first_segment.take() {
                resumed_bytes
            } else {
                match (*cx.memory).read_bytes(iov_base, iov_len) {
                    Ok(bytes) => bytes,
                    Err(MemoryError::ReadSuspended(suspension)) => {
                        return Ok(self.suspend_write_copy_in(
                            target,
                            OwnedCopyInOperation::Writev(WritevCopyInState {
                                iovecs,
                                nonblocking,
                                phase: WritevCopyInPhase::PerIovec { iovec_index, total },
                            }),
                            *suspension,
                        ));
                    }
                    Err(MemoryError::OutOfBounds { .. }) => {
                        match (*cx.memory).read_bytes_prefix(iov_base, iov_len) {
                            Ok(prefix) if !prefix.is_empty() => prefix,
                            Err(MemoryError::ReadSuspended(suspension)) => {
                                return Ok(self.suspend_write_copy_in(
                                    target,
                                    OwnedCopyInOperation::Writev(WritevCopyInState {
                                        iovecs,
                                        nonblocking,
                                        phase: WritevCopyInPhase::PerIovec { iovec_index, total },
                                    }),
                                    *suspension,
                                ));
                            }
                            _ => {
                                // Bytes already written are already visible in the
                                // file, so reporting EFAULT here would both lose the
                                // count Linux returns AND leave the guest believing
                                // nothing was written. Report the short count instead;
                                // EFAULT is correct only when nothing moved.
                                if total > 0 {
                                    return Ok(DispatchOutcome::returned_len_or_errno(total));
                                }
                                return Ok(DispatchOutcome::errno(LINUX_EFAULT));
                            }
                        }
                    }
                    Err(_) => {
                        if total > 0 {
                            return Ok(DispatchOutcome::returned_len_or_errno(total));
                        }
                        return Ok(DispatchOutcome::errno(LINUX_EFAULT));
                    }
                }
            };
            // Preserve this before any destination arm takes ownership of
            // `bytes`; a parked in-memory pipe continuation uses it to
            // compute the aggregate copy boundary after a later iovec fault.
            let current_iovec_len = bytes.len();
            // Mirror `write`: check open_file FIRST so post-dup3
            // redirects (eg `dup3(pipe_write, 1)`) actually plumb
            // through the redirected description rather than the
            // built-in stdout buffer.
            if let Some(ref open_file) = target.open_file {
                let Some(io_lease) = target
                    .io_lease
                    .clone()
                    .or_else(|| open_file.description.retain_fd_lease())
                else {
                    return Ok(DispatchOutcome::errno(LINUX_EBADF));
                };
                let materialized_desc = Arc::clone(&open_file.description);
                let _materialized_resize = self.lock_materialized_file_write(&materialized_desc);
                let outcome: DispatchOutcome;
                let writeback: Option<FileWriteback>;
                {
                    let Some(mut open) =
                        crate::kernel::FileDescription::write_for_io(&open_file.description)
                    else {
                        return Ok(DispatchOutcome::errno(LINUX_EBADF));
                    };
                    match &mut *open {
                        OpenDescription::SyntheticDevice { kind, .. } => match kind {
                            carrick_vfs::SyntheticDeviceKind::Full => {
                                return Ok(DispatchOutcome::errno(LINUX_ENOSPC));
                            }
                            _ => {
                                outcome = DispatchOutcome::returned_len_or_errno(bytes.len());
                                writeback = None;
                            }
                        },
                        OpenDescription::VirtualConsole { console, .. } => {
                            console.write(&bytes);
                            outcome = DispatchOutcome::returned_len_or_errno(bytes.len());
                            writeback = None;
                        }
                        OpenDescription::PipeWriter { pipe, .. } => {
                            let pipe = Arc::clone(pipe);
                            let Some(wait_authority) =
                                target.slot_authority.map(WaitFdAuthority::logical)
                            else {
                                return Ok(DispatchOutcome::errno(LINUX_EBADF));
                            };
                            let tid = cx.tid();
                            let flags = open_file.description.common().status_flags();
                            drop(open);
                            outcome = write_pipe(
                                &bytes,
                                &pipe,
                                flags,
                                PipeWriteOperation {
                                    writer_lease: io_lease,
                                    tid,
                                    authority: wait_authority,
                                    is_interrupted: || {
                                        self.has_deliverable_dispatch_pending_for_wait(
                                            cx.kernel,
                                            tid,
                                            carrick_abi::WaitSigMask::NONE,
                                        )
                                    },
                                    notification: Some(PipeWriteNotification::new(
                                        self.captured_file_table().epoll_wake_handle(),
                                        Arc::clone(cx.kernel.kernel()),
                                    )),
                                },
                            );
                            writeback = None;
                        }
                        OpenDescription::HostPipe {
                            base,
                            host_fd,
                            is_read_end,
                            pipe_id,
                            pty,
                            bidirectional,
                            write_kind,
                            stdio_stream,
                            ..
                        } => {
                            if let Some(stream) = *stdio_stream {
                                if stream == 0 {
                                    return Ok(DispatchOutcome::errno(LINUX_EBADF));
                                }
                                if !self.io.inherits_host_stdio() {
                                    drop(open);
                                    return Ok(self.write_stdio_sink(stream, &bytes));
                                }
                            }
                            // pty ends and O_RDWR FIFOs are bidirectional;
                            // only real one-way pipe ends gate on is_read_end.
                            if *is_read_end && pty.is_none() && !*bidirectional {
                                return Ok(DispatchOutcome::errno(LINUX_EBADF));
                            }
                            let (bytes_to_write, consumed_count) = if let Some(PtyRole {
                                index,
                                is_master: true,
                            }) = pty
                            {
                                let orig_len = bytes.len();
                                let forwarded = crate::kernel::tty::process_master_write(
                                    cx.kernel.container().tty_registry(),
                                    crate::kernel::tty::TtyKey::Pty(*index),
                                    host_fd.raw(),
                                    &bytes,
                                );
                                let consumed = orig_len - forwarded.len();
                                (forwarded, consumed)
                            } else {
                                (bytes, 0)
                            };
                            outcome = if bytes_to_write.is_empty() && consumed_count > 0 {
                                DispatchOutcome::returned_len_or_errno(consumed_count)
                            } else {
                                let Some(wait_authority) =
                                    target.slot_authority.map(WaitFdAuthority::logical)
                                else {
                                    return Ok(DispatchOutcome::errno(LINUX_EBADF));
                                };
                                let host_wait_runner = self.host_wait_runner_for_ctx(cx);
                                let host_wait_ref =
                                    host_wait_runner.as_ref().map(|r| r as &dyn HostWaitRunner);
                                let res = write_host_pipe_owned(
                                    bytes_to_write,
                                    HostPipeWriteTarget::new(
                                        host_fd.raw(),
                                        Some(host_fd.clone()),
                                        nonblocking,
                                        *write_kind,
                                        target.tid,
                                        wait_authority,
                                        self.cross.host_signal(),
                                    )
                                    .with_pipe_state(self.host_pipe_capacity_state(
                                        base,
                                        *pipe_id,
                                        *is_read_end,
                                        *bidirectional,
                                        host_fd.raw(),
                                    ))
                                    .with_sigpipe(true)
                                    .with_host_wait(host_wait_ref),
                                )?;
                                match res {
                                    DispatchOutcome::Returned { value } => {
                                        let total = usize::try_from(value)
                                            .ok()
                                            .and_then(|v| v.checked_add(consumed_count));
                                        match total {
                                            Some(t) => DispatchOutcome::returned_len_or_errno(t),
                                            None => DispatchOutcome::errno(LINUX_EOVERFLOW),
                                        }
                                    }
                                    other => {
                                        if consumed_count > 0 {
                                            DispatchOutcome::returned_len_or_errno(consumed_count)
                                        } else {
                                            other
                                        }
                                    }
                                }
                            };
                            writeback = None;
                        }
                        OpenDescription::HostSocket { host_fd, type_, .. } => {
                            let Some(wait_authority) =
                                target.slot_authority.map(WaitFdAuthority::logical)
                            else {
                                return Ok(DispatchOutcome::errno(LINUX_EBADF));
                            };
                            let outbound_flow = open_file.description.common().outbound_flow();
                            let creds = self.cred_snapshot();
                            let task_id =
                                u32::try_from(cx.kernel.task().key().id.raw()).unwrap_or(0);
                            let pid =
                                crate::namespace::pid::ns_self_pid_for(cx.kernel, task_id) as i32;
                            let my_cred = crate::kernel::SocketPeerCred {
                                pid: crate::dispatch::abi_args::NsPid(pid),
                                uid: creds.ruid,
                                gid: creds.rgid,
                            };
                            let is_stream = *type_ == carrick_abi::LINUX_SOCK_STREAM;
                            let host_wait_runner = self.host_wait_runner_for_ctx(cx);
                            let host_wait_ref =
                                host_wait_runner.as_ref().map(|r| r as &dyn HostWaitRunner);
                            outcome = write_host_pipe_owned(
                                bytes,
                                HostPipeWriteTarget::new(
                                    host_fd.raw(),
                                    Some(host_fd.clone()),
                                    nonblocking,
                                    HostWriteKind::SocketLike,
                                    target.tid,
                                    wait_authority,
                                    self.cross.host_signal(),
                                )
                                .with_socket_flow(outbound_flow, Some(my_cred), is_stream)
                                .with_host_wait(host_wait_ref),
                            )?;
                            writeback = None;
                        }
                        OpenDescription::InMemorySocket { socket, .. } => {
                            let socket = Arc::clone(socket);
                            match socket.send_stream(&bytes, Vec::new()) {
                                Ok(written) => {
                                    self.notify_inmem_epoll();
                                    outcome = DispatchOutcome::returned_len_or_errno(written);
                                }
                                Err(LINUX_EAGAIN) if !nonblocking => {
                                    outcome = crate::dispatch::net::wait_in_memory_captured_slot(
                                        target.slot_authority,
                                        libc::POLLOUT,
                                        socket.get_sndtimeo(),
                                    );
                                }
                                Err(LINUX_EPIPE) => {
                                    outcome = DispatchOutcome::errno(LINUX_EPIPE);
                                }
                                Err(errno) => {
                                    outcome = DispatchOutcome::errno(errno);
                                }
                            }
                            writeback = None;
                        }
                        OpenDescription::HostFile {
                            host_fd, writable, ..
                        } => {
                            if !*writable {
                                return Ok(DispatchOutcome::errno(LINUX_EBADF));
                            }
                            // Mirror `write`(64): O_APPEND seeks to EOF, then
                            // libc::write to the real fd advances the shared
                            // kernel offset (visible across fork and to the
                            // readv that follows).
                            if LinuxOpenFlags::from_bits_truncate(
                                open_file.description.common().status_flags(),
                            )
                            .contains(LinuxOpenFlags::APPEND)
                            {
                                unsafe { libc::lseek(host_fd.raw(), 0, libc::SEEK_END) };
                            }
                            let Some(wait_authority) =
                                target.slot_authority.map(WaitFdAuthority::logical)
                            else {
                                return Ok(DispatchOutcome::errno(LINUX_EBADF));
                            };
                            let raw_fd = host_fd.raw();
                            let host_fd_owner = host_fd.clone();
                            host_fd_owner.record_sequential_io();
                            let host_wait_runner = self.host_wait_runner_for_ctx(cx);
                            let host_wait_ref =
                                host_wait_runner.as_ref().map(|r| r as &dyn HostWaitRunner);
                            outcome = write_host_pipe_owned(
                                bytes,
                                HostPipeWriteTarget::new(
                                    raw_fd,
                                    Some(host_fd_owner),
                                    nonblocking,
                                    HostWriteKind::RegularFile,
                                    target.tid,
                                    wait_authority,
                                    self.cross.host_signal(),
                                )
                                .with_host_wait(host_wait_ref),
                            )?;
                            if let DispatchOutcome::Returned { value } = outcome
                                && value > 0
                            {
                                self.invalidate_dentry_host_fd(raw_fd);
                            }
                            writeback = None;
                        }
                        OpenDescription::InMemoryFile {
                            path,
                            contents,
                            offset,
                            writable,
                            max_size,
                            ..
                        } => {
                            if !*writable {
                                return Ok(DispatchOutcome::errno(LINUX_EBADF));
                            }
                            let mut data = contents.write();
                            let write_offset = if LinuxOpenFlags::from_bits_truncate(
                                open_file.description.common().status_flags(),
                            )
                            .contains(LinuxOpenFlags::APPEND)
                            {
                                data.len()
                            } else {
                                *offset
                            };
                            let end = match write_offset.checked_add(bytes.len()) {
                                Some(e) => e,
                                None => return Ok(DispatchOutcome::errno(LINUX_EFBIG)),
                            };
                            if end > *max_size {
                                return Ok(DispatchOutcome::errno(LINUX_EFBIG));
                            }
                            if data.write_range(write_offset, &bytes).is_err() {
                                return Ok(DispatchOutcome::errno(LINUX_EFBIG));
                            }
                            *offset = end;
                            self.fs.rootfs_vfs.notify_inode_changed(path, None);
                            outcome = DispatchOutcome::returned_len_or_errno(bytes.len());
                            writeback = None;
                        }
                        file @ OpenDescription::File { .. } => {
                            match write_file_description(
                                &open_file.description,
                                file,
                                &bytes,
                                |offset, len| self.fsize_write_len(cx, offset, len),
                            ) {
                                Ok((written, range)) => {
                                    outcome = written;
                                    writeback = range;
                                }
                                Err(errno) => return Ok(DispatchOutcome::errno(errno)),
                            }
                        }
                        _ => return Ok(DispatchOutcome::errno(LINUX_EBADF)),
                    }
                }
                self.apply_file_writeback(writeback);
                if let DispatchOutcome::BlockingWrite(write) = outcome {
                    let next_iovec = if current_iovec_len < iov_len {
                        iovecs.len()
                    } else {
                        iovec_index + 1
                    };
                    return self.stage_writev_blocking_tail_from(
                        cx,
                        target,
                        iovecs,
                        nonblocking,
                        write,
                        current_iovec_len,
                        Vec::new(),
                        next_iovec,
                        total,
                    );
                }
                let DispatchOutcome::Returned { value } = outcome else {
                    // EAGAIN/EPIPE on this iovec. writev(2) is atomic across
                    // iovecs: if EARLIER iovecs were already written (total >
                    // 0), return that short count — NOT the error, which
                    // would discard bytes already sent and make the caller
                    // re-send from offset 0 (libuv's stream flow control then
                    // never completes a write: ipc_heavy_traffic_deadlock_bug,
                    // bw stuck at 0). Only surface the error when nothing has
                    // been written yet.
                    //
                    // For EPIPE specifically with nothing written: a broken
                    // pipe/socket (read end closed) → EPIPE AND a SIGPIPE on
                    // the writer, same as write(2) (busybox `yes | head`
                    // wants exit 141, write05).
                    if total > 0 {
                        return Ok(DispatchOutcome::returned_len_or_errno(total));
                    }
                    return Ok(self.raise_sigpipe_on_epipe(cx, outcome));
                };
                total = total
                    .checked_add(value as usize)
                    .ok_or(DispatchError::LengthTooLarge(u64::MAX))?;
                // A SHORT write on this iovec (host send buffer full) ends the
                // writev: the rest of this iovec and all later iovecs are
                // unsent. Returning the partial `total` is correct writev(2)
                // semantics; continuing would write a later iovec AFTER an
                // unfilled earlier one — a gap/reorder in the byte stream.
                if (value as usize) < iov_len {
                    return Ok(DispatchOutcome::returned_len_or_errno(total));
                }
                continue;
            }
            // Full write loop per iovec — never drop the tail on an
            // O_NONBLOCK slave; a hard error ends the writev.
            match self.write_stdio_sink(target.fd, &bytes) {
                DispatchOutcome::Returned { value } => {
                    total = total
                        .checked_add(value as usize)
                        .ok_or(DispatchError::LengthTooLarge(u64::MAX))?;
                    if (value as usize) < iov_len {
                        return Ok(DispatchOutcome::returned_len_or_errno(total));
                    }
                }
                other => return Ok(other),
            }
        }

        Ok(DispatchOutcome::returned_len_or_errno(total))
    }

    #[allow(clippy::too_many_arguments)]
    fn stage_writev_blocking_tail_from<M: CurrentMmMemory>(
        &self,
        cx: &mut SyscallCtx<'_, M>,
        target: WriteTarget,
        iovecs: Vec<LinuxIovec>,
        nonblocking: bool,
        write: BlockingWrite,
        current_iovec_len: usize,
        mut tail: Vec<u8>,
        start_index: usize,
        total: usize,
    ) -> Result<DispatchOutcome, DispatchError> {
        // `write_pipe` has committed a prefix of this iovec.
        // The continuation must retain the rest of the writev
        // aggregate in-order; completing only this iovec would
        // report a short count after the reactor has delivered
        // later bytes. Stage the tail exactly once at the park
        // boundary, after the ordinary sequential reads have
        // already established this iovec's prefix.
        for rem_index in start_index..iovecs.len() {
            let remaining = iovecs[rem_index];
            let remaining_len = usize::try_from(remaining.iov_len)
                .map_err(|_| DispatchError::LengthTooLarge(remaining.iov_len))?;
            if remaining_len == 0 {
                continue;
            }
            match (*cx.memory).read_bytes(remaining.iov_base, remaining_len) {
                Ok(bytes) => tail.extend_from_slice(&bytes),
                Err(MemoryError::ReadSuspended(suspension)) => {
                    return Ok(self.suspend_write_copy_in(
                        target,
                        OwnedCopyInOperation::Writev(WritevCopyInState {
                            iovecs,
                            nonblocking,
                            phase: WritevCopyInPhase::BlockingWriteTail {
                                write,
                                current_iovec_len,
                                tail,
                                next_iovec: rem_index + 1,
                                total,
                            },
                        }),
                        *suspension,
                    ));
                }
                Err(_) => {
                    // The pipe iterator commits full guest-page
                    // copy blocks across the writev aggregate.
                    // A fault discards only the incomplete final
                    // block, not every valid later iovec. Keep
                    // the staged suffix through that aggregate
                    // boundary. The boundary may cut the staged
                    // suffix of the current iovec; only bytes at
                    // or before the continuation offset were
                    // already committed and are irreversible.
                    let boundary = writev_pipe_fault_boundary(total, current_iovec_len, tail.len());
                    let write = match &write.target {
                        crate::dispatch::outcome::BlockingWriteTarget::InMemoryPipe(_) => {
                            write.with_in_memory_pipe_writev_boundary(tail, total, boundary)
                        }
                        crate::dispatch::outcome::BlockingWriteTarget::Host(_) => {
                            write.with_writev_tail(tail, total)
                        }
                        // Eventfd owns one scalar operation, not a byte stream.
                        crate::dispatch::outcome::BlockingWriteTarget::EventFd(_) => write,
                    };
                    return Ok(DispatchOutcome::BlockingWrite(write));
                }
            }
        }
        let boundary = total
            .saturating_add(current_iovec_len)
            .saturating_add(tail.len());
        let write = match &write.target {
            crate::dispatch::outcome::BlockingWriteTarget::InMemoryPipe(_) => {
                write.with_in_memory_pipe_writev_boundary(tail, total, boundary)
            }
            crate::dispatch::outcome::BlockingWriteTarget::Host(_) => {
                write.with_writev_tail(tail, total)
            }
            crate::dispatch::outcome::BlockingWriteTarget::EventFd(_) => write,
        };
        Ok(DispatchOutcome::BlockingWrite(write))
    }
}

#[cfg(test)]
mod writev_pipe_copy_tests {
    use super::writev_pipe_fault_boundary;
    use crate::dispatch::fs::pipe::PIPE_BUF;

    #[test]
    fn later_fault_keeps_only_completed_aggregate_copy_blocks() {
        let first = 256 * 1024;
        assert_eq!(writev_pipe_fault_boundary(0, first - 1, PIPE_BUF), first);
        assert_eq!(
            writev_pipe_fault_boundary(0, first, PIPE_BUF),
            first + PIPE_BUF
        );
        assert_eq!(
            writev_pipe_fault_boundary(0, first + 1, PIPE_BUF),
            first + PIPE_BUF
        );
        assert_eq!(
            writev_pipe_fault_boundary(0, first, PIPE_BUF + 1),
            first + PIPE_BUF
        );
        assert_eq!(writev_pipe_fault_boundary(0, first + 1, 32), first);
    }

    #[test]
    fn later_fault_never_truncates_the_already_admitted_current_vector() {
        assert_eq!(
            writev_pipe_fault_boundary(3, PIPE_BUF * 2, PIPE_BUF),
            PIPE_BUF * 3
        );
    }
}

#[cfg(test)]
mod iovec_owner_wait_tests {
    use super::*;
    use carrick_guest_mem::{GuestMemory, MemoryError};

    struct Gated(carrick_el1_abi::PortalOwnerWait);
    impl GuestMemory for Gated {
        fn read_bytes_raw(&self, _: u64, _: usize) -> Result<Vec<u8>, MemoryError> {
            Err(MemoryError::OwnerWait(self.0))
        }
        fn write_bytes_raw(&mut self, _: u64, _: &[u8]) -> Result<(), MemoryError> {
            panic!("iovec intake has no output");
        }
    }
    impl CurrentMmMemory for Gated {}

    #[test]
    fn readv_iovec_intake_preserves_direct_owner_refusal() {
        let wait = crate::dispatch::copyout::owner_fixture::editor_wait();
        let result = read_iovecs_from(&Gated(wait), 0x4000, 1, Vec::new(), 0);
        let Err(error) = result else {
            panic!("the closed owner must refuse iovec intake");
        };
        assert_eq!(
            error.into_outcome(),
            DispatchOutcome::OwnerMemoryWait { wait, committed: 0 }
        );
    }
}
