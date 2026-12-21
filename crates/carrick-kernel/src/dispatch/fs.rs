//! Filesystem syscall handlers — VFS-routed file I/O.
//!
//! These are methods on [`SyscallDispatcher`] (see `super` for the dispatcher
//! struct, the normalized dispatch table, and the [`DispatchOutcome`] protocol).
//! This module and its `fs/` submodules implement every path- and fd-bearing
//! syscall: `openat`/`read`/`write`/`close`, the `*stat*` family, directory
//! ops, `rename`/`link`/`unlink`, `fcntl` (incl. POSIX record locks),
//! `sendfile`/`copy_file_range`, xattrs, and the access checks.
//!
//! # Routing: VFS mount table first, rootfs+overlay fallthrough
//!
//! A path-bearing syscall is resolved against [`fs::FsState`] in two layers.
//! First the unified VFS mount table ([`fs::FsState::vfs_mounts`]) — `DevVfs` at
//! `/dev`, `ProcVfs` at `/proc`, `SysVfs` at `/sys`. If a mount claims the path
//! and handles the operation, its answer wins. Otherwise the call *falls
//! through* (`VfsOpenAttempt::FallThrough`) to the `/` mount
//! ([`fs::FsState::rootfs_vfs`]): an immutable OCI rootfs layered under a
//! writable overlay. Reads see the overlay shadowing the rootfs; writes,
//! creates, and metadata changes land in the overlay (the base image is never
//! mutated). The rootfs/overlay is held as a typed field rather than a regular
//! mount because ~50 legacy call sites still reach into it directly.
//!
//! With `--fs host`, regular-file opens are backed by a real macOS fd
//! (`OpenDescription::HostFile`) so the guest sees the host's APFS, mediated by
//! cap-std; in the default in-memory mode an `openat` of a rootfs/overlay file
//! materializes its bytes into an `OpenDescription::File`/`Directory`. Either
//! way the descriptor lands in the fd table (see [`fd_table`]).
//!
//! # Linux↔Darwin translation lives here
//!
//! macOS does the heavy lifting (real `libc` calls under the hood for host
//! backends), but the *shapes* differ and every divergence is reconciled in
//! this module: the `struct flock` field order and `l_type` constants
//! (`forward_record_lock`), the `struct stat`/`statx` wire layout
//! (`fs/stat.rs`), `AT_*`/`O_*` flag bits, `S_IF*` type bits, the `dirent64`
//! record format, and the magic `/proc/self/fd/N` re-open symlinks. The guiding
//! rule is "be Linux, on Darwin": where a constant or layout collides, the Linux
//! value is what the guest must observe.
//!
//! # Submodules (`fs/`)
//!
//! Pure `impl SyscallDispatcher` splits (WS-F3), type-transparent to callers:
//! `state` (the [`fs::FsState`]/[`fs::RuntimeIo`] owned state), `fd_helpers`
//! (the lowest-free-fd allocator + `install_fd*` + typed fd-kind accessors),
//! `pathres` (layered path/symlink resolution across the rootfs layers),
//! `stat` (fd stat/statx record assembly), `sendfile` (data-movement +
//! the Darwin `copyfile`/`fclonefileat` fast path), `access` (DAC checks),
//! and `xattr`.
pub(in crate::dispatch::fs) use super::LinuxPipe2Flags;
pub(in crate::dispatch::fs) use super::LinuxSpliceFlags;
pub(in crate::dispatch::fs) use super::dispatcher::{FsCrossSubsystem, MmExecutorReleaser};
pub(in crate::dispatch::fs) use super::*;
pub(in crate::dispatch::fs) use crate::linux_abi::{
    LINUX_ELOOP, LINUX_ENOSPC, LINUX_ENXIO, LINUX_EOVERFLOW, LINUX_SEEK_DATA, LINUX_SEEK_HOLE,
};
pub(in crate::dispatch::fs) use crate::vfs::PtyRole;

// Preserve use of parent and abi imports across the submodule split.
const _: () = {
    let _ = (
        LINUX_SEEK_CUR,
        LINUX_SEEK_END,
        LINUX_SEEK_SET,
        LINUX_SIGXFSZ,
        LINUX_ENOSPC,
        LINUX_ENXIO,
        LINUX_EOVERFLOW,
        LINUX_SEEK_DATA,
        LINUX_SEEK_HOLE,
    );
};

// Invariants verified by static continuation tests; fd producers live in `fs/transfer.rs` and `fs/rw.rs`:
// - captured_slot_authority(guest_fd)
// - captured_slot_authority(fd)
// - captured_slot_authority(fd.0)
// - WaitFdAuthority::logical
// - [in_fd.0, out_fd.0]
// - complete_wait_fd_authority

use carrick_abi::syscall::nr;
use carrick_vfs::errno::HostSyscallResult as _;

syscall_table! {
    /// Per-module syscall routing for the `fs` subsystem (Task A1).
    ///
    /// Owns the `number → handler` arms for every syscall this module
    /// implements. `resolve_handler` in `dispatch/mod.rs` chains this with
    /// the other modules' tables. Add a `fs` syscall by adding an arm
    /// HERE — no shared routing table to edit.
    pub(crate) fn dispatch_fs;
    nr::IO_SETUP => io_setup,
    nr::IO_DESTROY => io_destroy,
    nr::IO_SUBMIT => io_submit,
    nr::IO_CANCEL => io_cancel,
    nr::IO_GETEVENTS => io_getevents,
    nr::GETCWD => getcwd,
    nr::DUP => dup,
    nr::DUP3 => dup3,
    nr::CARRICK_PRIVATE_X86_DUP2 => dup2,
    nr::CARRICK_PRIVATE_X86_STAT => x86_stat,
    nr::CARRICK_PRIVATE_X86_FSTAT => x86_fstat,
    nr::CARRICK_PRIVATE_X86_LSTAT => x86_lstat,
    nr::CARRICK_PRIVATE_X86_NEWFSTATAT => x86_newfstatat,
    nr::INOTIFY_INIT1 => inotify_init1,
    nr::INOTIFY_ADD_WATCH => inotify_add_watch,
    nr::INOTIFY_RM_WATCH => inotify_rm_watch,
    nr::IOCTL => ioctl,
    nr::FLOCK => flock,
    nr::MKNODAT => mknodat,
    nr::FTRUNCATE => ftruncate,
    nr::FALLOCATE => fallocate_syscall,
    nr::FACCESSAT => faccessat,
    nr::MKDIRAT => mkdirat,
    nr::UNLINKAT => unlinkat,
    nr::SYMLINKAT => symlinkat,
    nr::LINKAT => linkat,
    nr::RENAMEAT => renameat,
    nr::CHDIR => chdir,
    nr::FCHDIR => fchdir,
    nr::CHROOT => chroot,
    nr::FCHMOD => fchmod,
    nr::FCHMODAT => fchmodat,
    nr::FCHMODAT2 => fchmodat2, // validates the flags arg (nr 53 ignores it)
    nr::FCHOWNAT => fchownat,
    nr::FCHOWN => fchown,
    nr::OPENAT => openat,
    nr::CLOSE => close,
    nr::PIPE2 => pipe2,
    nr::GETDENTS64 => getdents64,
    nr::LSEEK => lseek,
    nr::READ => read,
    nr::WRITE => write_dispatch,
    nr::READV => readv,
    nr::WRITEV => writev_dispatch,
    nr::PREAD64 => pread64,
    nr::PWRITE64 => pwrite64_dispatch,
    nr::PREADV => preadv,
    nr::PWRITEV => pwritev_dispatch,
    nr::SENDFILE => sendfile,
    nr::VMSPLICE => vmsplice,
    nr::SPLICE => splice,
    nr::READLINKAT => readlinkat,
    nr::NEWFSTATAT => newfstatat,
    nr::FSTAT => fstat,
    nr::SYNC => sync,
    nr::FSYNC => fsync,
    nr::FDATASYNC => fdatasync,
    nr::UTIMENSAT => utimensat,
    nr::FANOTIFY_INIT => fanotify_init,
    nr::FANOTIFY_MARK => fanotify_mark,
    nr::NAME_TO_HANDLE_AT => name_to_handle_at,
    nr::SYNCFS => syncfs,
    nr::SYNC_FILE_RANGE => sync_file_range,
    nr::CACHESTAT => cachestat,
    nr::RENAMEAT2 => renameat2,
    nr::MEMFD_CREATE => memfd_create,
    nr::MEMFD_SECRET => memfd_secret,
    nr::COPY_FILE_RANGE => copy_file_range,
    // preadv2/pwritev2: positional vectored I/O plus a RWF_* flags arg. The
    // flags are advisory for our backing — RWF_HIPRI (high-priority hint),
    // RWF_{D,}SYNC (durability; we don't buffer), RWF_NOWAIT (a regular file
    // never blocks) — so we route to preadv/pwritev, whose 5-arg handlers
    // ignore the trailing flags. (A future RWF_APPEND need would want its own
    // pwritev2 handler that writes at EOF.)
    nr::PREADV2 => preadv,
    nr::PWRITEV2 => pwritev_dispatch,
    nr::STATX => statx,
    nr::CLOSE_RANGE => close_range,
    nr::OPENAT2 => openat2,
    nr::FACCESSAT2 => faccessat2,
    nr::SETXATTR => sys_setxattr_path,
    nr::LSETXATTR => sys_lsetxattr_path,
    nr::FSETXATTR => sys_setxattr_fd,
    nr::GETXATTR => sys_getxattr_path,
    nr::LGETXATTR => sys_lgetxattr_path,
    nr::FGETXATTR => sys_getxattr_fd,
    nr::LISTXATTR => sys_listxattr_path,
    nr::LLISTXATTR => sys_llistxattr_path,
    nr::FLISTXATTR => sys_listxattr_fd,
    nr::REMOVEXATTR => sys_removexattr_path,
    nr::LREMOVEXATTR => sys_lremovexattr_path,
    nr::FREMOVEXATTR => sys_removexattr_fd,
    nr::STATFS => sys_statfs,
    nr::FSTATFS => sys_fstatfs,
    nr::TRUNCATE => sys_truncate,
    nr::TEE => tee,
}

mutation_syscall_table! {
    pub(crate) fn dispatch_fs_mutation;
    nr::FCNTL => fcntl,
}

/// Canonical (AArch64) numbers of the syscalls that STRUCTURALLY mutate the path
/// namespace — create/remove/rename a directory, symlink, or special node.
/// These are the only fs syscalls that can change how an UNRELATED path
/// resolves, so a successful one must invalidate the fork-coherent resolve
/// cache ([`carrick_vfs::fs_resolve_cache`]). The numbers mirror the `=> handler` arms
/// in the `syscall_table!` above; content-only writes (write/pwrite/ftruncate)
/// are deliberately EXCLUDED so a syscall-bound write loop keeps its cached
/// resolves. Bumping is unconditional (even on a failed mutation) — a spurious
/// invalidation only costs a re-resolve, whereas missing one would serve a
/// stale path, and these syscalls are never in a hot loop.
pub(crate) fn is_structural_namespace_mutation(canonical_nr: u64) -> bool {
    matches!(
        canonical_nr,
        33      // mknodat
            | 34  // mkdirat
            | 35  // unlinkat  (unlink + rmdir via AT_REMOVEDIR)
            | 36  // symlinkat
            | 37  // linkat
            | 38  // renameat
            | 276 // renameat2
    )
}

/// Who one description-level I/O core serves. The guest syscall handler and
/// the native host-file venue run the same core against an open description;
/// only this caller differs.
#[derive(::core::clone::Clone, ::core::marker::Copy)]
pub(in crate::dispatch) enum IoCaller<'a> {
    /// A guest task's syscall. Its kernel context admits owner-memory
    /// copyouts and names the task's `/proc/self`.
    Task(&'a crate::kernel::KernelContext),
    /// The native host-file venue. The destination is the carrier-owned
    /// record buffer (never owner memory), and the caller has no host task
    /// and therefore no `/proc/self` here.
    CarrierBuffer,
}

impl<'a> IoCaller<'a> {
    pub(in crate::dispatch) fn task(self) -> Option<&'a crate::kernel::KernelContext> {
        match self {
            Self::Task(kernel) => Some(kernel),
            Self::CarrierBuffer => None,
        }
    }

    pub(in crate::dispatch) fn visible_self(self) -> Option<u32> {
        self.task().and_then(proc_synthetic::proc_visible_self)
    }
}

/// An owner-memory copy reached without a task: a carrier buffer never is
/// owner memory, so this names a broken caller, not a guest condition.
pub(in crate::dispatch) fn carrier_buffer_is_not_owner_memory() -> super::DispatchError {
    super::DispatchError::MemoryPreparation("a carrier record buffer is never owner memory".into())
}

#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
)]
pub(super) enum SuspendedCopyoutKind {
    GetXattr {
        size: usize,
    },
    ListXattr {
        size: usize,
    },
    ProcmapQuery {
        query: carrick_abi::LinuxProcmapQuery,
    },
}

pub(in crate::dispatch::fs) struct SuspendedCopyout {
    thread: std::sync::Weak<crate::kernel::Thread>,
    kind: SuspendedCopyoutKind,
    address: u64,
    bytes: Vec<u8>,
    offset: usize,
}

mod access;
mod attr;
mod close_dup;
pub(in crate::dispatch) mod directory;
pub(in crate::dispatch) mod fd_helpers;
pub(crate) mod ioctl;
#[cfg(test)]
pub(crate) use ioctl::{inet4_interfaces_from_model, resolve_tiocspgrp};
mod legacy_aio;
pub(crate) mod locks;
pub(crate) use locks::*;
// The record-lock contention fixture is part of the kernel's test-support
// surface (the continuation suites build a blocked writer from it), so it is
// re-exported `pub` where the rest of the lock glob stays crate-internal.
#[cfg(any(test, feature = "test-support"))]
pub use locks::RecordLockContentionFixture;
pub(crate) mod lookup;
mod mount;
pub(crate) mod notify;
mod open;
pub(in crate::dispatch) use open::resolve_native_proc_syscall_stat;
pub(in crate::dispatch) mod pathres;
pub(crate) mod pipe;
pub(crate) mod proc_synthetic;
pub(crate) use proc_synthetic::*;
pub(crate) mod rw;
mod sendfile;
mod stat;
pub(in crate::dispatch) use stat::implicit_stdio_stat_record;
#[cfg(test)]
pub(in crate::dispatch) use stat::test_pause;
pub mod state;
mod transfer;
mod xattr;
pub(crate) use super::dispatcher::FsView;
pub(in crate::dispatch) use lookup::{LookupIntent, LookupTarget};
pub(crate) use open::OpenAtArgs;
pub(in crate::dispatch) use open::{InstalledFd, OpenSink};
pub(crate) use pipe::*;
pub(in crate::dispatch) use rw::CarrierWritten;
pub use state::MountRetirement;
pub use state::StdioSink;
use state::*;
pub(crate) use state::{FsState, HostSparseExtentsRegistry};
pub(crate) use state::{LegacyAioContextId, SplicePushback};
pub(super) use state::{RuntimeIo, host_fd_offset};

pub(super) fn vfs_md_to_rootfs_md_helper(path: &str, md: &carrick_vfs::Metadata) -> RootFsMetadata {
    vfs_md_to_rootfs_md(path, md)
}

pub(super) fn get_last_error() -> i32 {
    carrick_portable::errno()
}

/// Linux pipe2 / fcntl(F_SETOWN/F_SETFL) coordinates FASYNC signals across BOTH
/// ends of an anonymous pipe. To let the write end know which read end to wake
/// (and vice-versa) even after either end has been duplicated or forked into
/// a child process, Carrick generates a 64-bit pipe identity from the host
/// device and inode numbers assigned by the kernel on the first fstat. We
/// stamp BOTH ends of a freshly-created pipe with one shared FASYNC join key.
/// Include both host device and inode: inode numbers are only unique within a
/// device, and Carrick adopts streams from devfs and several filesystems. The
/// value is read before fork and copied to the other pipe end, so both ends
/// retain one Linux identity even though BSD assigns them different inodes.
/// Returns `0` if fstat fails; `0` is never a valid armed FASYNC key.
pub(super) fn host_inode_pipe_id(host_fd: i32) -> u64 {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(host_fd, &mut st) } != 0 {
        return 0;
    }
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for byte in (st.st_dev as u64)
        .to_le_bytes()
        .into_iter()
        .chain((st.st_ino as u64).to_le_bytes())
    {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    if hash == 0 { 1 } else { hash }
}

pub(super) fn host_pipe_readable_bytes(host_fd: i32) -> Result<usize, LinuxErrno> {
    let mut readable: libc::c_int = 0;
    let rc = unsafe { libc::ioctl(host_fd, libc::FIONREAD, &mut readable) };
    rc.host_syscall_errno()?;
    usize::try_from(readable).map_err(|_| LINUX_EINVAL)
}

/// The readable PREFIX of a gather list, plus whether the walk stopped on an
/// unreadable segment.
///
/// `writev` is not all-or-nothing on Linux: the kernel copies segments in order
/// and stops at the first one it cannot read, returning the bytes it already
/// transferred. Only a fault with ZERO bytes transferred is `EFAULT`.
pub(super) struct GatheredIovecBytes {
    pub(super) bytes: Vec<u8>,
    pub(super) faulted: bool,
}

pub(super) enum GatheredIovecOutcome {
    Ready(GatheredIovecBytes),
    Suspended {
        bytes: Vec<u8>,
        next_iovec: usize,
        suspension: Box<carrick_guest_mem::MemoryReadSuspension>,
    },
}

pub(super) fn gather_bounded_iovec_bytes_from(
    memory: &impl CurrentMmMemory,
    iovecs: &[LinuxIovec],
    start_iovec: usize,
    mut bytes: Vec<u8>,
) -> Result<Option<GatheredIovecOutcome>, LinuxErrno> {
    let mut total = 0usize;
    for iovec in iovecs {
        let len = usize::try_from(iovec.iov_len).map_err(|_| LINUX_EINVAL)?;
        total = total.checked_add(len).ok_or(LINUX_EINVAL)?;
        if total > crate::dispatch::MAX_RW_COUNT {
            return Ok(None);
        }
    }

    if bytes.capacity() < total {
        bytes.reserve(total - bytes.len());
    }
    let mut faulted = false;
    for (offset, iovec) in iovecs[start_iovec..].iter().enumerate() {
        let index = start_iovec + offset;
        let len = usize::try_from(iovec.iov_len).map_err(|_| LINUX_EINVAL)?;
        // A zero-length segment is never dereferenced, so a `{NULL, 0}` entry
        // must be skipped rather than faulted.
        if len == 0 {
            continue;
        }
        // Stop at the first unreadable segment and keep what came before it.
        // Returning EFAULT for the whole call discards a transfer Linux would
        // have performed (LTP `writev07` writes 4x64 bytes with the SECOND
        // iovec on a PROT_NONE page and requires the return value 64, the file
        // content, and the advanced offset).
        match memory.read_bytes(iovec.iov_base, len) {
            Ok(chunk) => bytes.extend_from_slice(&chunk),
            Err(MemoryError::ReadSuspended(suspension)) => {
                return Ok(Some(GatheredIovecOutcome::Suspended {
                    bytes,
                    next_iovec: index + 1,
                    suspension,
                }));
            }
            Err(MemoryError::OutOfBounds { .. }) => {
                match memory.read_bytes_prefix(iovec.iov_base, len) {
                    Ok(prefix) if !prefix.is_empty() => {
                        let short = prefix.len() < len;
                        bytes.extend_from_slice(&prefix);
                        if short {
                            faulted = true;
                            break;
                        }
                    }
                    Err(MemoryError::ReadSuspended(suspension)) => {
                        return Ok(Some(GatheredIovecOutcome::Suspended {
                            bytes,
                            next_iovec: index + 1,
                            suspension,
                        }));
                    }
                    _ => {
                        faulted = true;
                        break;
                    }
                }
            }
            Err(_) => {
                faulted = true;
                break;
            }
        }
    }
    Ok(Some(GatheredIovecOutcome::Ready(GatheredIovecBytes {
        bytes,
        faulted,
    })))
}

pub(super) fn gather_bounded_iovec_bytes(
    memory: &impl CurrentMmMemory,
    iovecs: &[LinuxIovec],
) -> Result<Option<GatheredIovecBytes>, LinuxErrno> {
    match gather_bounded_iovec_bytes_from(memory, iovecs, 0, Vec::new())? {
        Some(GatheredIovecOutcome::Ready(gathered)) => Ok(Some(gathered)),
        Some(GatheredIovecOutcome::Suspended { bytes, .. }) => Ok(Some(GatheredIovecBytes {
            bytes,
            faulted: true,
        })),
        None => Ok(None),
    }
}

/// Linux path-length limits enforced at the guest syscall/API input boundary:
/// NAME_MAX (255) per component, PATH_MAX (4096) for the whole path. Either
/// overflow → ENAMETOOLONG. (`PATH_MAX` includes the NUL, so the usable length is 4095.)
pub(in crate::dispatch) fn check_path_length(path: &str) -> Result<(), LinuxErrno> {
    const NAME_MAX: usize = 255;
    const PATH_MAX: usize = 4096;
    if path.len() >= PATH_MAX {
        return Err(LINUX_ENAMETOOLONG);
    }
    for component in path.split('/') {
        if component.len() > NAME_MAX {
            return Err(LINUX_ENAMETOOLONG);
        }
    }
    Ok(())
}

/// Enforce NAME_MAX (255) per component on internal canonical paths without
/// restricting total path length, allowing deep directory hierarchies beyond PATH_MAX.
pub(in crate::dispatch) fn check_component_length(path: &str) -> Result<(), LinuxErrno> {
    const NAME_MAX: usize = 255;
    for component in path.split('/') {
        if component.len() > NAME_MAX {
            return Err(LINUX_ENAMETOOLONG);
        }
    }
    Ok(())
}

pub(super) fn path_is_under_or_equal(path: &str, root: &str) -> bool {
    let path = path.trim_end_matches('/');
    let root = root.trim_end_matches('/');
    if root.is_empty() || root == "/" {
        return true;
    }
    path == root
        || path
            .strip_prefix(root)
            .is_some_and(|rest| rest.starts_with('/'))
}

use super::fd_table::is_anon_overlay_path;

pub(in crate::dispatch) struct FsHostWaitContext<'cross, 'releaser> {
    cross: &'cross dyn FsCrossSubsystem,
    releaser: std::cell::RefCell<&'releaser mut dyn MmExecutorReleaser>,
}

impl<'cross, 'releaser> FsHostWaitContext<'cross, 'releaser> {
    pub(in crate::dispatch) fn new(
        cross: &'cross dyn FsCrossSubsystem,
        releaser: &'releaser mut dyn MmExecutorReleaser,
    ) -> Self {
        Self {
            cross,
            releaser: std::cell::RefCell::new(releaser),
        }
    }
}

impl<'cross, 'releaser> super::io_pipe::HostWaitRunner for FsHostWaitContext<'cross, 'releaser> {
    fn run_with_host_wait(
        &self,
        op: &mut dyn FnMut(),
    ) -> Result<(), super::outcome::DispatchError> {
        let mut releaser = self.releaser.borrow_mut();
        self.cross.with_host_wait(&mut **releaser, op)
    }
}

impl<'a> FsView<'a> {
    pub(in crate::dispatch) fn host_wait_runner<'ctx>(
        &self,
        releaser: &'ctx mut dyn MmExecutorReleaser,
    ) -> FsHostWaitContext<'a, 'ctx> {
        FsHostWaitContext::new(self.cross, releaser)
    }

    pub(in crate::dispatch) fn host_wait_runner_for_ctx<'ctx, M: CurrentMmMemory>(
        &self,
        cx: &'ctx mut super::SyscallCtx<'_, M>,
    ) -> Option<FsHostWaitContext<'a, 'ctx>> {
        if !cx.can_host_wait() {
            None
        } else {
            Some(FsHostWaitContext::new(self.cross, cx))
        }
    }

    /// Only owned host arguments may cross this boundary. Guest memory and
    /// open-description guards must be released before calling it.
    fn with_host_wait<M: carrick_guest_mem::CurrentMmMemory, T>(
        &self,
        cx: &mut super::SyscallCtx<'_, M>,
        operation: impl FnOnce() -> T,
    ) -> Result<T, super::DispatchError> {
        if !cx.can_host_wait() {
            return Ok(operation());
        }
        let mut operation = Some(operation);
        let mut result = None;
        self.cross.with_host_wait(cx, &mut || {
            let run = operation.take().unwrap_or_else(|| {
                carrick_fatal!("dispatch::host_wait", "host operation invoked twice")
            });
            result = Some(run());
        })?;
        Ok(result.unwrap_or_else(|| {
            carrick_fatal!("dispatch::host_wait", "host operation was not invoked")
        }))
    }
    #[inline]
    pub(super) fn captured_file_table(&self) -> Arc<crate::kernel::FileTable> {
        self.cross.captured_file_table()
    }

    #[inline]
    pub fn capture_one_task_context(
        &self,
    ) -> Result<crate::kernel::KernelContext, crate::kernel::KernelError> {
        let binding = self.kernel_binding.read();
        binding.capture(crate::kernel::LinuxTid::for_task_leader(binding.task_id()))
    }

    #[inline]
    pub(in crate::dispatch) fn captured_slot_authority(
        &self,
        fd: i32,
    ) -> Option<crate::kernel::objects::FileSlotAuthority> {
        self.cross.captured_slot_authority(fd)
    }

    #[inline]
    pub(super) fn captured_fs_context(&self) -> Arc<crate::kernel::FsContext> {
        self.cross.captured_fs_context()
    }

    #[inline]
    pub(super) fn cred_snapshot(&self) -> Arc<crate::kernel::Credentials> {
        self.cross.cred_snapshot()
    }

    #[inline]
    pub fn cwd(&self) -> String {
        self.cross.cwd()
    }

    #[inline]
    pub(crate) fn task_rlimits(&self) -> crate::kernel::RlimitSet {
        if let Some(limits) = resources::rlimits() {
            return limits;
        }
        #[cfg(test)]
        if let Ok(context) = self.capture_one_task_context() {
            return context.task().rlimits();
        }
        crate::kernel::RlimitSet::carrick_defaults()
    }

    #[inline]
    pub(crate) fn effective_resource_limit(&self, resource: u64) -> LinuxRlimit {
        let Ok(resource) = carrick_abi::LinuxResource::from_guest_arg(resource) else {
            return LinuxRlimit::new(LINUX_RLIM_INFINITY, LINUX_RLIM_INFINITY);
        };
        self.task_rlimits().get(resource)
    }

    #[inline]
    pub fn signal_is_ignored(&self, context: &crate::kernel::KernelContext, signum: i32) -> bool {
        signal::signal_is_ignored(context, signum)
    }

    #[inline]
    pub fn mark_signal_pending(
        &self,
        context: &crate::kernel::KernelContext,
        tid: crate::thread::ThreadId,
        signum: i32,
    ) {
        signal::mark_signal_pending(context, tid, signum);
    }

    #[inline]
    pub(crate) fn ctx_tid<M: CurrentMmMemory>(ctx: &SyscallCtx<M>) -> crate::thread::ThreadId {
        SyscallDispatcher::ctx_tid(ctx)
    }

    #[allow(dead_code)]
    #[inline]
    pub(super) fn linux_page_size(&self) -> u64 {
        self.page_geometry.linux_page_size
    }

    #[inline]
    pub(super) fn page_geometry(&self) -> crate::page_profile::PageGeometry {
        self.page_geometry
    }

    #[inline]
    pub(super) fn event_ring_guest_pid(&self) -> i32 {
        let Ok(context) = self.capture_one_task_context() else {
            return 0;
        };
        let pid = context.task().key().id.raw();
        if pid != 0 {
            pid
        } else {
            context.thread().key().tid.raw()
        }
    }

    pub(crate) fn record_fd_close_owner(&self, fd: i32, guest_tid: i32, open_file: &OpenFile) {
        let guest_pid = self.event_ring_guest_pid();
        let refs_before = open_file.description.fd_ref_count();
        crate::event_ring::rec(crate::event_ring::FDOWNER, guest_pid, guest_tid, fd);
        crate::event_ring::rec(
            crate::event_ring::FDREF,
            guest_pid,
            fd,
            i32::try_from(refs_before).unwrap_or(i32::MAX),
        );
    }

    pub(super) fn current_groups(&self) -> Vec<carrick_abi::NsGid> {
        super::creds::resolve_current_groups(&self.cred_snapshot(), |path| {
            self.read_exec_file_head(path, 64 * 1024)
        })
    }

    #[inline]
    pub(super) fn proc_status_signal_masks(
        &self,
        context: &crate::kernel::KernelContext,
    ) -> (
        crate::linux_abi::SigSet,
        crate::linux_abi::SigSet,
        crate::linux_abi::SigSet,
    ) {
        signal::proc_status_signal_masks(context)
    }

    #[inline]
    pub fn exec_host_fs_fallback(&self) -> bool {
        self.exec_host_fs_fallback
    }

    #[inline]
    pub(in crate::dispatch) fn close_needs_mqueue_alias_scan(open_file: &OpenFile) -> bool {
        SyscallDispatcher::close_needs_mqueue_alias_scan(open_file)
    }

    pub(in crate::dispatch) fn detach_fd_from_epolls(&self, fd: i32) {
        self.cross.detach_fd_from_epolls(fd);
    }

    pub(in crate::dispatch) fn detach_open_file_from_epolls(&self, fd: i32, open_file: &OpenFile) {
        self.cross.detach_open_file_from_epolls(fd, open_file);
    }

    pub(in crate::dispatch) fn close_open_file_and_free_pty(&self, open_file: &OpenFile) {
        self.cross.close_open_file_and_free_pty(open_file);
    }

    pub(in crate::dispatch) fn mqueue_owner_alias_closed(
        &self,
        files: &Arc<crate::kernel::FileTable>,
        open_file: &OpenFile,
    ) {
        self.cross.mqueue_owner_alias_closed(files, open_file);
    }

    pub(in crate::dispatch) fn mqueue_owner_alias_closed_known(
        &self,
        file_table: crate::kernel::FileTableId,
        open_file: &OpenFile,
        alias_remains: bool,
    ) {
        self.cross
            .mqueue_owner_alias_closed_known(file_table, open_file, alias_remains);
    }

    pub(crate) fn close_draining_file_table(
        &self,
        kernel: &Arc<crate::kernel::Kernel>,
        files: &Arc<crate::kernel::FileTable>,
        owner: Option<crate::kernel::TaskKey>,
        exec_successor: Option<&Arc<crate::kernel::FileTable>>,
    ) {
        self.cross
            .close_draining_file_table(kernel, files, owner, exec_successor);
    }

    pub(crate) fn with_kernel_resources<R>(
        &self,
        context: &crate::kernel::KernelContext,
        operation: impl FnOnce() -> R,
    ) -> R {
        resources::with_captured_resources(context, operation)
    }

    pub fn set_cwd(&self, path: &str) {
        let path = normalize_abs_path(path);
        let fs_context = self.captured_fs_context();
        fs_context.set_cwd(path);
    }

    pub(in crate::dispatch) fn rename_open_paths(&self, resolved_old: &str, resolved_new: &str) {
        self.cross.rename_open_paths(resolved_old, resolved_new);
    }

    #[inline]
    pub fn signal_mask_for(
        &self,
        context: &crate::kernel::KernelContext,
        tid: crate::thread::ThreadId,
    ) -> carrick_abi::SigSet {
        signal::signal_mask_for(context, tid)
    }

    #[inline]
    pub fn signal_blocked(
        &self,
        context: &crate::kernel::KernelContext,
        tid: crate::thread::ThreadId,
        signum: i32,
    ) -> bool {
        signal::signal_blocked(context, tid, signum)
    }

    pub(crate) fn has_deliverable_dispatch_pending_for_wait(
        &self,
        context: &crate::kernel::KernelContext,
        tid: crate::thread::ThreadId,
        sig_mask: carrick_abi::WaitSigMask,
    ) -> bool {
        self.cross
            .has_deliverable_dispatch_pending_for_wait(context, tid, sig_mask)
    }

    #[inline]
    pub(super) fn fd_is_nonblocking(&self, fd: i32) -> bool {
        let Some(open_file) = self.open_file(fd) else {
            return false;
        };
        carrick_abi::LinuxOpenFlags::from_bits_truncate(
            open_file.description.common().status_flags(),
        )
        .contains(carrick_abi::LinuxOpenFlags::NONBLOCK)
    }

    #[allow(dead_code)]
    pub(crate) fn mem(&self) -> arc_swap::Guard<Arc<DispatchMmAuthority>> {
        self.mm_binding.current.load()
    }

    pub(crate) fn begin_host_alias_dispatch<'permit>(
        &self,
        permit: &'permit mm_mutation::HostAliasPermit<'_>,
    ) -> HostAliasDispatchGuard<'permit> {
        self.mm_binding.begin_dispatch(permit, false)
    }

    pub(in crate::dispatch) fn memfd_has_writable_shared_map(
        &self,
        description: &Arc<crate::kernel::FileDescription>,
    ) -> bool {
        self.cross.memfd_has_writable_shared_map(description)
    }

    pub(crate) fn authority_call(
        &self,
        table: Arc<crate::kernel::FileTable>,
        slot: crate::kernel::objects::FileSlotAuthority,
        command: crate::file_authority::Command,
    ) -> Result<crate::file_authority::Outcome, AuthorityCallError> {
        self.cross.authority_call(table, slot, command)
    }

    pub(crate) fn notify_inmem_epoll(&self) {
        self.cross.notify_inmem_epoll();
    }

    pub(in crate::dispatch) fn io_uring_description(
        &self,
        fd: i32,
    ) -> Option<Arc<crate::kernel::FileDescription>> {
        self.cross.io_uring_description(fd)
    }

    pub(super) fn io_is_nonblocking(&self, fd: i32, msg_flags: i32) -> bool {
        self.fd_is_nonblocking(fd)
            || carrick_abi::LinuxMsgFlags::from_bits_retain(msg_flags)
                .contains(carrick_abi::LinuxMsgFlags::DONTWAIT)
    }

    pub(in crate::dispatch) fn range_touches_secretmem(&self, start: u64, len: u64) -> bool {
        self.cross.range_touches_secretmem(start, len)
    }

    pub(super) fn resume_copyout_bytes<M: CurrentMmMemory>(
        &self,
        context: &crate::kernel::KernelContext,
        memory: &mut M,
        kind: SuspendedCopyoutKind,
        address: u64,
    ) -> Option<DispatchOutcome> {
        let current_thread = Arc::downgrade(context.thread());
        let resumed = {
            let mut lock_state = self.fs.classic_record_locks.state();
            let table = &mut lock_state.suspended_copyouts;
            table.retain(|entry| entry.thread.strong_count() > 0);
            let pos = table
                .iter()
                .position(|entry| entry.thread.ptr_eq(&current_thread))?;
            let entry = table.swap_remove(pos);
            if entry.kind == kind && entry.address == address {
                Some(entry)
            } else {
                None
            }
        }?;
        Some(self.copyout_bytes_from_offset(
            context,
            memory,
            kind,
            address,
            &resumed.bytes,
            resumed.offset,
        ))
    }

    pub(super) fn take_suspended_procmap_query(
        &self,
        context: &crate::kernel::KernelContext,
        arg: u64,
    ) -> Option<(carrick_abi::LinuxProcmapQuery, usize)> {
        let current_thread = Arc::downgrade(context.thread());
        let mut lock_state = self.fs.classic_record_locks.state();
        let table = &mut lock_state.suspended_copyouts;
        table.retain(|entry| entry.thread.strong_count() > 0);
        let pos = table
            .iter()
            .position(|entry| entry.thread.ptr_eq(&current_thread))?;
        let entry = table.swap_remove(pos);
        if let SuspendedCopyoutKind::ProcmapQuery { query } = entry.kind
            && entry.address == arg
        {
            Some((query, entry.offset))
        } else {
            None
        }
    }

    pub(super) fn save_suspended_procmap_query(
        &self,
        context: &crate::kernel::KernelContext,
        arg: u64,
        query: carrick_abi::LinuxProcmapQuery,
        name_offset: usize,
    ) {
        let current_thread = Arc::downgrade(context.thread());
        let mut lock_state = self.fs.classic_record_locks.state();
        let table = &mut lock_state.suspended_copyouts;
        table.retain(|entry| {
            entry.thread.strong_count() > 0 && !entry.thread.ptr_eq(&current_thread)
        });
        table.push(SuspendedCopyout {
            thread: current_thread,
            kind: SuspendedCopyoutKind::ProcmapQuery { query },
            address: arg,
            bytes: Vec::new(),
            offset: name_offset,
        });
    }

    pub(super) fn copyout_bytes<M: CurrentMmMemory>(
        context: &crate::kernel::KernelContext,
        memory: &mut M,
        address: u64,
        bytes: &[u8],
        success: DispatchOutcome,
    ) -> DispatchOutcome {
        use super::copyout::{COPYOUT_MAX_BYTES, UserSlot, prepare};
        if bytes.is_empty() {
            return match prepare(context, memory, [Some(UserSlot::new(address, 0))]) {
                Ok(out) => match out.commit([&[]]) {
                    Ok(()) => success,
                    Err(fault) => fault.outcome(),
                },
                Err(refusal) => refusal.into_outcome(),
            };
        }
        let mut offset = 0usize;
        while offset < bytes.len() {
            let chunk_len = (bytes.len() - offset).min(COPYOUT_MAX_BYTES);
            let Some(chunk_addr) = address.checked_add(offset as u64) else {
                return DispatchOutcome::errno(LINUX_EFAULT);
            };
            let out = match prepare(
                context,
                memory,
                [Some(UserSlot::new(chunk_addr, chunk_len))],
            ) {
                Ok(out) => out,
                Err(refusal) => return refusal.into_outcome(),
            };
            if let Err(fault) = out.commit([&bytes[offset..offset + chunk_len]]) {
                return fault.outcome();
            }
            offset += chunk_len;
        }
        success
    }

    pub(super) fn copyout_bytes_with_kind<M: CurrentMmMemory>(
        &self,
        context: &crate::kernel::KernelContext,
        memory: &mut M,
        kind: SuspendedCopyoutKind,
        address: u64,
        bytes: &[u8],
    ) -> DispatchOutcome {
        if let Some(outcome) = self.resume_copyout_bytes(context, memory, kind, address) {
            return outcome;
        }
        self.copyout_bytes_from_offset(context, memory, kind, address, bytes, 0)
    }

    fn copyout_bytes_from_offset<M: CurrentMmMemory>(
        &self,
        context: &crate::kernel::KernelContext,
        memory: &mut M,
        kind: SuspendedCopyoutKind,
        address: u64,
        bytes: &[u8],
        mut offset: usize,
    ) -> DispatchOutcome {
        use super::copyout::{COPYOUT_MAX_BYTES, UserSlot, prepare};
        let success = DispatchOutcome::returned_len_or_errno(bytes.len());
        if bytes.is_empty() {
            return match prepare(context, memory, [Some(UserSlot::new(address, 0))]) {
                Ok(out) => match out.commit([&[]]) {
                    Ok(()) => success,
                    Err(fault) => fault.outcome(),
                },
                Err(refusal) => refusal.into_outcome(),
            };
        }
        while offset < bytes.len() {
            let chunk_len = (bytes.len() - offset).min(COPYOUT_MAX_BYTES);
            let Some(chunk_addr) = address.checked_add(offset as u64) else {
                return DispatchOutcome::errno(LINUX_EFAULT);
            };
            let out = match prepare(
                context,
                memory,
                [Some(UserSlot::new(chunk_addr, chunk_len))],
            ) {
                Ok(out) => out,
                Err(refusal) => {
                    let current_thread = Arc::downgrade(context.thread());
                    let mut lock_state = self.fs.classic_record_locks.state();
                    let table = &mut lock_state.suspended_copyouts;
                    table.retain(|entry| {
                        entry.thread.strong_count() > 0 && !entry.thread.ptr_eq(&current_thread)
                    });
                    table.push(SuspendedCopyout {
                        thread: current_thread,
                        kind,
                        address,
                        bytes: bytes.to_vec(),
                        offset,
                    });
                    return refusal.into_outcome();
                }
            };
            if let Err(fault) = out.commit([&bytes[offset..offset + chunk_len]]) {
                return fault.outcome();
            }
            offset += chunk_len;
        }
        success
    }

    #[inline]
    pub fn read_signalfd<M: CurrentMmMemory>(
        &self,
        context: &crate::kernel::KernelContext,
        memory: &mut M,
        address: u64,
        length: usize,
        mask: carrick_abi::SigSet,
        tid: crate::thread::ThreadId,
    ) -> DispatchOutcome {
        super::signal::read_signalfd(context, memory, address, length, mask, tid)
    }

    pub(super) fn perf_event_state(&self, fd: i32) -> Option<Arc<super::perf::PerfEventState>> {
        self.cross.perf_event_state(fd)
    }

    pub(super) fn perf_event_ioctl<M: CurrentMmMemory>(
        &self,
        cx: &mut SyscallCtx<M>,
        fd: i32,
        state: &Arc<super::perf::PerfEventState>,
        request: u64,
        arg: u64,
    ) -> DispatchOutcome {
        match self
            .cross
            .perf_event_ioctl_out(cx.reporter, fd, state, request, arg)
        {
            Ok(Some(bytes)) => Self::copyout_bytes(
                cx.kernel,
                &mut *cx.memory,
                arg,
                &bytes,
                DispatchOutcome::Returned { value: 0 },
            ),
            Ok(None) => DispatchOutcome::Returned { value: 0 },
            Err(errno) => DispatchOutcome::errno(errno),
        }
    }

    pub(super) fn read_perf_event<M: CurrentMmMemory>(
        &self,
        context: &crate::kernel::KernelContext,
        memory: &mut M,
        address: u64,
        length: usize,
        state: &Arc<super::perf::PerfEventState>,
    ) -> DispatchOutcome {
        match self.cross.perf_event_read_bytes(state, length) {
            Ok(bytes) => Self::copyout_bytes(
                context,
                memory,
                address,
                &bytes,
                DispatchOutcome::returned_len_or_errno(bytes.len()),
            ),
            Err(errno) => DispatchOutcome::errno(errno),
        }
    }

    pub(in crate::dispatch) fn host_socket_lookup(
        &self,
        fd: i32,
    ) -> Result<(HostFd, i32), LinuxErrno> {
        self.cross.host_socket_lookup(fd)
    }

    pub(in crate::dispatch) fn socket_guest_type(&self, fd: i32) -> Option<i32> {
        self.cross.socket_guest_type(fd)
    }

    pub(in crate::dispatch) fn complete_wait_fd_authority(
        &self,
        outcome: DispatchOutcome,
        files: &crate::kernel::objects::FileTable,
        guest_fds: impl IntoIterator<Item = i32>,
    ) -> DispatchOutcome {
        let guest_fds = guest_fds.into_iter().collect::<Vec<_>>();
        self.cross
            .complete_wait_fd_authority(outcome, files, &guest_fds)
    }

    #[inline]
    pub(crate) fn hvpatch_process(&self) -> Option<Arc<dyn crate::kernel::CarrierProcess>> {
        self.proc.lock().hvpatch_process.clone()
    }

    pub(super) fn mem_snapshot(&self) -> mem::MemState {
        self.cross.mem_snapshot()
    }

    pub(super) fn synthetic_proc_identity(
        &self,
        context: &crate::kernel::KernelContext,
    ) -> Option<carrick_vfs::SyntheticProcIdentity> {
        Some(()).and_then(|()| {
            let task = context.task();
            let identity = context.kernel().task_identity(task.key().id).ok()?;
            let to_ns = |raw: i32| {
                u32::try_from(raw)
                    .ok()
                    .and_then(|raw| crate::namespace::pid::kernel_to_ns_for(context, raw))
            };
            Some(carrick_vfs::SyntheticProcIdentity {
                pid: to_ns(identity.task.id.raw())?,
                tid: to_ns(context.thread().key().tid.raw())?,
                ppid: identity
                    .parent
                    .and_then(|parent| to_ns(parent.id.raw()))
                    .unwrap_or(0),
                pgrp: crate::namespace::pid::process_group_to_ns_for(
                    context,
                    identity.process_group,
                )?,
                session: crate::namespace::pid::session_to_ns_for(context, identity.session)?,
                user_cpu_us: task.self_cpu_us(),
                system_cpu_us: task.self_system_cpu_us(),
            })
        })
    }

    pub(super) fn synthetic_proc_processes(
        context: &crate::kernel::KernelContext,
        hvpatch_process: Option<&dyn crate::kernel::CarrierProcess>,
    ) -> Option<Vec<carrick_vfs::SyntheticProcProcess>> {
        SyscallDispatcher::synthetic_proc_processes(context, hvpatch_process)
    }

    pub(super) fn synthetic_proc_process(
        context: &crate::kernel::KernelContext,
        registry: &crate::kernel::Registry,
        process: crate::kernel::core::LiveProcess,
        init: crate::kernel::TaskKey,
    ) -> Option<carrick_vfs::SyntheticProcProcess> {
        SyscallDispatcher::synthetic_proc_process(context, registry, process, init)
    }

    pub(super) fn synthetic_proc_threads(
        &self,
        context: &crate::kernel::KernelContext,
        registry: Option<&crate::thread::ThreadRegistry>,
    ) -> Option<Vec<carrick_vfs::SyntheticProcThread>> {
        #[cfg(target_os = "macos")]
        let states: Option<std::collections::HashMap<_, _>> = registry.map(|r| {
            r.thread_ports()
                .into_iter()
                .filter(|&(_, port)| port != 0)
                .map(|(id, port)| (id, crate::host_proc::thread_run_state_char(port)))
                .collect()
        });
        #[cfg(any(target_os = "linux", target_os = "freebsd", target_os = "netbsd"))]
        let states: Option<std::collections::HashMap<_, _>> =
            registry.map(|r| r.thread_state_chars().into_iter().collect());
        let mut threads: Vec<_> = context
            .task()
            .threads()
            .into_iter()
            .map(|thread| {
                let registry_id = thread.registry_id();
                let internal_tid = u32::try_from(thread.key().tid.raw()).ok()?;
                let visible_tid = crate::namespace::pid::kernel_to_ns_for(context, internal_tid)?;
                let comm = registry
                    .and_then(|r| r.thread_name(registry_id))
                    .or_else(|| {
                        carrick_thread::thread::container_thread_name(
                            context.container().id(),
                            registry_id,
                        )
                    })
                    .map(|name| {
                        let len = name
                            .iter()
                            .position(|&byte| byte == 0)
                            .unwrap_or(name.len());
                        String::from_utf8_lossy(&name[..len]).into_owned()
                    });
                let state = thread
                    .linux_run_state()
                    .or_else(|| states.as_ref().and_then(|m| m.get(&registry_id).copied()))
                    .unwrap_or('R');
                Some(carrick_vfs::SyntheticProcThread {
                    tid: visible_tid,
                    state,
                    comm,
                    user_cpu_us: thread.cpu_us(),
                    system_cpu_us: thread.system_cpu_us(),
                    processor: thread.last_cpu(),
                    cpus_allowed: thread.affinity(),
                })
            })
            .collect::<Option<Vec<_>>>()?;
        threads.sort_by_key(|thread| thread.tid);
        Some(threads)
    }

    #[allow(dead_code)]
    pub(super) fn synthetic_proc_context(
        &self,
        context: &crate::kernel::KernelContext,
    ) -> Result<crate::vfs::SyntheticProcContext, super::mem::ObservationBusy> {
        self.synthetic_proc_context_observed(context, || {})
    }

    #[allow(dead_code)]
    pub(super) fn synthetic_proc_context_observed(
        &self,
        context: &crate::kernel::KernelContext,
        after_proc_snapshot: impl FnOnce(),
    ) -> Result<crate::vfs::SyntheticProcContext, super::mem::ObservationBusy> {
        let (sig_ignored, sig_caught, sig_shdpnd) = self.proc_status_signal_masks(context);
        let (sig_ignored, sig_caught, sig_shdpnd) =
            (sig_ignored.raw(), sig_caught.raw(), sig_shdpnd.raw());
        let (hvpatch_process, executable_path, argv, task_comm, timerslack_ns, guest_arch, environ) = {
            let proc = self.proc.lock();
            (
                proc.hvpatch_process.clone(),
                proc.executable_path.clone(),
                proc.argv.clone(),
                super::linux_task_name_to_string(&proc.task_name),
                proc.timerslack,
                proc.reported_arch(),
                proc.env.clone(),
            )
        };
        let guest_hostname = context.task().uts_ns().nodename();
        let network_model = context.task().net_ns().view().as_ref().clone();
        after_proc_snapshot();
        let mem = self.mem_snapshot();
        let memory = mem.proc_memory()?;
        let creds = self.cred_snapshot();
        let groups = self.current_groups();
        let oom_score_adj = hvpatch_process
            .as_ref()
            .map(|process| {
                process
                    .kernel_graph()
                    .registry()
                    .oom_score_adj_by_pid_for_container(context.container().id())
                    .into_iter()
                    .filter_map(|(pid, value)| {
                        crate::namespace::pid::kernel_to_ns_for(context, pid)
                            .map(|pid| (pid, value))
                    })
                    .collect()
            })
            .unwrap_or_default();
        let creds_ns = context.task().creds_ns();
        let processes = Self::synthetic_proc_processes(context, hvpatch_process.as_deref());
        let zombies = hvpatch_process.map(|process| {
            process
                .kernel_graph()
                .registry()
                .exited_processes_for_container(context.container().id())
                .into_iter()
                .filter_map(|zombie| {
                    let to_ns = |raw: i32| {
                        u32::try_from(raw)
                            .ok()
                            .and_then(|raw| crate::namespace::pid::kernel_to_ns_for(context, raw))
                    };
                    Some(carrick_vfs::SyntheticProcZombie {
                        pid: to_ns(zombie.key.id.raw())?,
                        ppid: zombie
                            .parent
                            .and_then(|parent| to_ns(parent.id.raw()))
                            .unwrap_or(1),
                        pgrp: zombie.namespace_process_group,
                        session: zombie.namespace_session,
                        comm: zombie.diagnostic_name,
                        user_cpu_us: u64::try_from(zombie.rusage.user_time.as_micros())
                            .unwrap_or(0),
                        system_cpu_us: u64::try_from(zombie.rusage.system_time.as_micros())
                            .unwrap_or(0),
                    })
                })
                .collect()
        });
        Ok(crate::vfs::SyntheticProcContext {
            guest_cpus: Some(context.kernel().guest_cpus()),
            executable_path,
            argv,
            task_comm,
            timerslack_ns,
            guest_arch,
            guest_hostname,
            environ,
            open_fds: self.open_fd_numbers(),
            network: self.network.spec.clone(),
            network_model: Some(network_model),
            runtime_endpoint_container: Some(context.container().id()),
            auxv: mem.linux_auxv_image,
            address_space_regions: memory.regions,
            locked_memory: memory.locked,
            brk_current: memory.brk_current,
            mmap_next: memory.mmap_next,
            heap_base: mem.layout.heap_base,
            native_guest_va: self.page_geometry().native_geometry().is_some(),
            ruid: creds.ruid,
            euid: creds.euid,
            suid: creds.suid,
            rgid: creds.rgid,
            egid: creds.egid,
            sgid: creds.sgid,
            groups,
            sig_ignored,
            sig_caught,
            sig_shdpnd,
            identity: self.synthetic_proc_identity(context),
            oom_score_adj,
            creds_ns,
            processes,
            threads: self.synthetic_proc_threads(context, None),
            zombies,
            sysvipc_shm: self.sysvipc_shm_table(),
            sysvipc_sem: self.sysvipc_sem_table(),
            sysvipc_msg: self.sysvipc_msg_table(),
        })
    }

    pub(super) fn is_synthetic_virtual_path(
        &self,
        context: &crate::kernel::KernelContext,
        path: &str,
    ) -> Result<bool, super::mem::ObservationBusy> {
        self.cross.is_synthetic_virtual_path(context, path)
    }

    /// [`Self::is_synthetic_virtual_path`] for a caller that may have no task
    /// view: a native caller has no caller-relative synthetic tree.
    pub(super) fn is_task_synthetic_path(
        &self,
        context: Option<&crate::kernel::KernelContext>,
        path: &str,
    ) -> Result<bool, super::mem::ObservationBusy> {
        context.map_or(Ok(false), |context| {
            self.is_synthetic_virtual_path(context, path)
        })
    }

    pub(super) fn read_exec_file_head(&self, path: &str, max: usize) -> Option<Vec<u8>> {
        self.read_exec_file_head_at(path, max).or_else(|| {
            let resolved = self.exec_symlink_resolved(path)?;
            self.read_exec_file_head_at(&resolved, max)
        })
    }

    fn read_exec_file_head_at(&self, path: &str, max: usize) -> Option<Vec<u8>> {
        match self.fs.rootfs_vfs.overlay.lookup_kind(path) {
            Some(carrick_vfs::fs_backend::OverlayEntryKind::File) => {
                return self.fs.rootfs_vfs.overlay.file_head(path, max);
            }
            Some(carrick_vfs::fs_backend::OverlayEntryKind::Dir)
            | Some(carrick_vfs::fs_backend::OverlayEntryKind::Deleted) => return None,
            None => {}
        }
        if let Some(bytes) = self
            .fs
            .rootfs_vfs
            .rootfs
            .as_ref()
            .and_then(|r| r.read_head(path, max).ok())
        {
            return Some(bytes);
        }
        self.fs
            .vfs_mounts
            .resolve(path)
            .and_then(|m| m.vfs.read_file(path).ok())
            .map(|mut bytes| {
                bytes.truncate(max);
                bytes
            })
    }

    fn exec_symlink_resolved(&self, path: &str) -> Option<String> {
        let resolved = self.canonicalize_following(path).ok()?;
        (resolved != path).then_some(resolved)
    }

    #[track_caller]
    pub(super) fn captured_mm(&self) -> Arc<crate::kernel::Mm> {
        self.cross.captured_mm()
    }

    #[inline]
    pub(super) fn pty_table(&self) -> &std::sync::Arc<parking_lot::Mutex<crate::vfs::PtyTable>> {
        &self.fs.pty_table
    }

    pub(crate) fn identity_pid(&self) -> u32 {
        self.cross.identity_pid()
    }

    pub(super) fn sysvipc_shm_table(&self) -> String {
        self.cross.sysvipc_shm_table()
    }

    pub(super) fn sysvipc_sem_table(&self) -> String {
        self.cross.sysvipc_sem_table()
    }

    pub(super) fn sysvipc_msg_table(&self) -> String {
        self.cross.sysvipc_msg_table()
    }

    #[inline]
    pub(crate) fn invalidate_dentry_host_fd(&self, raw_fd: i32) {
        self.fs.rootfs_vfs.invalidate_host_fd(raw_fd);
    }

    pub(super) fn record_fd_open_path(&self, fd: i32, path: String) {
        let description = self.open_file(fd).map(|open_file| open_file.description);
        // The description's own path goes through the inspect authority;
        // only a name distinct from the recorded spelling needs another copy.
        let description_path = description
            .as_ref()
            .and_then(|description| description.distinct_open_path_snapshot(&path));
        self.captured_file_table()
            .write_fd_open_paths()
            .insert_with_description_path(fd, path, description_path);
        self.require_close_effects_for_open_fd(fd);
    }

    pub(super) fn require_close_effects_for_open_fd(&self, fd: i32) {
        let Some(description) = self.open_file(fd).map(|open_file| open_file.description) else {
            return;
        };
        // Only a live watch can need the close effect: skip the per-open
        // path copy (and its allocations) when no watch exists.
        if !self.fs.inotify_registry.is_empty()
            && self
                .lookup_recorded_fd_open_path(fd)
                .or_else(|| description.open_path_snapshot())
                .as_deref()
                .is_some_and(|path| self.fs.inotify_registry.has_watches_covering(path))
        {
            description
                .require_close_effects(carrick_el1_abi::ipc::fd::CloseEffects::INOTIFY_CLOSE);
        }
        if !self.fs.classic_record_locks.is_empty() {
            let file = Self::ring_close_file_identity(&description);
            let owner = self
                .capture_one_task_context()
                .ok()
                .map(|context| LogicalRecordLockOwner::from(context.task().key()));
            if file.zip(owner).is_some_and(|(file, owner)| {
                self.fs.classic_record_locks.holds_file_owner(&file, owner)
            }) {
                description.require_close_effects(
                    carrick_el1_abi::ipc::fd::CloseEffects::POSIX_RECORD_LOCKS,
                );
            }
        }
    }

    pub(super) fn require_inotify_close_effects_for_open_files(&self) {
        for fd in self.open_fd_numbers() {
            let Some(description) = self.open_file(fd).map(|open| open.description) else {
                continue;
            };
            let path = self
                .lookup_recorded_fd_open_path(fd)
                .or_else(|| description.open_path_snapshot());
            if path
                .as_deref()
                .is_some_and(|path| self.fs.inotify_registry.has_watches_covering(path))
            {
                description
                    .require_close_effects(carrick_el1_abi::ipc::fd::CloseEffects::INOTIFY_CLOSE);
            }
        }
    }

    pub(super) fn lookup_recorded_fd_open_path(&self, fd: i32) -> Option<String> {
        self.captured_file_table()
            .read_fd_open_paths()
            .get(&fd)
            .cloned()
    }

    pub(super) fn write_shared_supported(&self, fd: i32) -> bool {
        let Some(open_file) = self.open_file(fd) else {
            return true;
        };
        // Routing needs only the description's kind, which a delegation
        // never changes: inspect it without recalling.
        open_file
            .description
            .inspect_kind(|open| {
                matches!(
                    open,
                    OpenDescription::EventFd { .. }
                | OpenDescription::PipeWriter { .. }
                // PipeReader is shared-safe: write dispatch on a pipe read end returns
                // Linux EBADF immediately without performing mutable or legacy-only state transitions.
                | OpenDescription::PipeReader { .. }
                | OpenDescription::HostPipe { .. }
                | OpenDescription::HostSocket { .. }
                | OpenDescription::InMemorySocket { .. }
                | OpenDescription::HostFile { .. }
                // In-memory regular files (incl. the unnamed O_TMPFILE inode and
                // overlay-backed `SyntheticFile`s) carry their `contents`/`offset`
                // behind the description's own `RwLock`, and the overlay backend
                // is interior-mutable (`set_file_contents(&self, …)`). The `write`
                // handler's File arm is therefore safe on the multi-threaded shared
                // path. Without this, a write(2) to such an fd from a *threaded*
                // guest (e.g. CPython) fell through `dispatch_threaded_shared` →
                // ENOSYS — `tempfile.TemporaryFile()` (O_TMPFILE) writes failed
                // only under multithreading, surfacing as 58 ERRORs in test_csv.
                | OpenDescription::File { .. }
                | OpenDescription::SyntheticFile { .. }
                | OpenDescription::ProcExecutable { .. }
                | OpenDescription::SyntheticDevice { .. }
                )
            })
            .unwrap_or(true)
    }

    fn record_unimplemented_virtual_file(
        reporter: &CompatReporter,
        path: &str,
    ) -> Option<DispatchOutcome> {
        if path.starts_with("/proc/") {
            reporter.record(CompatEvent::proc_read_unimplemented(path.to_owned()));
            Some(DispatchOutcome::errno(LINUX_ENOENT))
        } else if path.starts_with("/sys/") {
            // /sys paths that are synthesized must not be recorded as unimplemented;
            // they are handled by the synthetic open path before reaching ENOENT.
            if crate::vfs::sys::synthetic_file(path, None).is_some() {
                return None;
            }
            reporter.record(CompatEvent::sys_read_unimplemented(path.to_owned()));
            Some(DispatchOutcome::errno(LINUX_ENOENT))
        } else {
            None
        }
    }

    pub(super) fn fd_is_valid(&self, fd: i32) -> bool {
        (is_stdio_fd(fd) && !self.stdio_is_closed(fd)) || self.fd_table_contains(fd)
    }

    /// True if `fd` was opened with `O_PATH`. Such a descriptor names a
    /// filesystem location but is not "open" for I/O: read/write/fchmod/fchown/
    /// ioctl/fgetxattr must all fail with EBADF (LTP open13). The flag is
    /// preserved in the description's status_flags at open time.
    pub(super) fn fd_is_o_path(&self, fd: i32) -> bool {
        self.open_file(fd).is_some_and(|of| {
            LinuxOpenFlags::from_bits_truncate(of.description.common().status_flags())
                .contains(LinuxOpenFlags::PATH)
        })
    }

    /// True iff `fd` is a `memfd_secret(2)` description. Secret memory has no
    /// file read/write methods, so the read/write/pread/readv/… family and
    /// splice/sendfile/copy_file_range all fail EINVAL on it — the only data
    /// path is a MAP_SHARED mapping. (memfdsecret probe; LTP splice07's
    /// "memfd secret" rows.)
    pub(super) fn fd_is_secretmem(&self, fd: i32) -> bool {
        self.open_file(fd)
            .is_some_and(|of| of.description.common().secretmem())
    }

    /// `EFBIG` iff growing a file to `length` would exceed this process's
    /// `RLIMIT_FSIZE` soft limit.
    ///
    /// truncate(2)/ftruncate(2): "EFBIG — the argument `length` is larger than
    /// the maximum file size", and getrlimit(2) defines RLIMIT_FSIZE as that
    /// maximum. carrick consulted no limit at all, so LTP truncate03's
    /// `{ TEST_FILE3, MAX_FSIZE*2, EFBIG }` case simply succeeded.
    ///
    /// DELIBERATE DIVERGENCE, stated plainly: Linux also generates SIGXFSZ
    /// alongside the errno. carrick returns the errno only. Raising a signal
    /// whose default disposition terminates the process is not something to
    /// add speculatively; it is tracked separately and gated on a probe that
    /// observes what the Docker oracle actually delivers.
    fn rlimit_fsize_errno(&self, length: i64) -> Option<LinuxErrno> {
        let limit = self
            .effective_resource_limit(carrick_abi::LINUX_RLIMIT_FSIZE)
            .rlim_cur;
        if limit == carrick_abi::LINUX_RLIM_INFINITY {
            return None;
        }
        (length as u64 > limit).then_some(crate::linux_abi::LINUX_EFBIG)
    }

    fn truncate(
        &self,
        context: &crate::kernel::KernelContext,
        pathname: GuestPtr,
        length: u64,
        memory: &impl CurrentMmMemory,
    ) -> Result<DispatchOutcome, DispatchError> {
        let length = i64::from_ne_bytes(length.to_ne_bytes());
        if length < 0 {
            return Ok(DispatchOutcome::errno(LINUX_EINVAL));
        }
        let path = read_guest_c_string(memory, pathname.0)?;
        self.truncate_path(Some(context), &path, length)
    }

    pub(in crate::dispatch) fn truncate_path(
        &self,
        context: Option<&crate::kernel::KernelContext>,
        path: &str,
        length: i64,
    ) -> Result<DispatchOutcome, DispatchError> {
        if length < 0 {
            return Ok(DispatchOutcome::errno(LINUX_EINVAL));
        }
        if path.is_empty() {
            return Ok(DispatchOutcome::errno(LINUX_ENOENT));
        }
        let resolved = self.resolve_at_path(LINUX_AT_FDCWD, path)?;
        let resolved = match self.canonicalize_following(&resolved) {
            Ok(resolved) => resolved,
            Err(errno) => return Ok(DispatchOutcome::errno(errno)),
        };
        if self.mutation_path_needs_task(context, &resolved) {
            return Ok(DispatchOutcome::errno(carrick_abi::LINUX_ENOSYS));
        }
        if let Some(context) = context
            && self.is_synthetic_virtual_path(context, &resolved)?
        {
            return Ok(DispatchOutcome::errno(LINUX_EROFS));
        }
        // A path a mount claims is truncated by that mount, as `open` routes
        // it (#3000): a bind mount truncates its host file through the host
        // size door, a read-only mount answers EROFS, and a rootfs file the
        // mount shadows is never touched.
        if let Some(m) = self.fs.vfs_mounts.resolve(&resolved) {
            if let Err(errno) = m.vfs.check_truncate(&m.full_path) {
                return Ok(DispatchOutcome::errno(errno));
            }
            if context.is_some()
                && let Some(errno) = self.rlimit_fsize_errno(length)
            {
                return Ok(DispatchOutcome::errno(errno));
            }
            crate::el1_delegation::recall_vfs_path(m.vfs, &m.full_path);
            return Ok(match m.vfs.truncate(&m.full_path, length as u64) {
                Ok(()) => DispatchOutcome::Returned { value: 0 },
                Err(errno) => DispatchOutcome::errno(errno),
            });
        }
        // Layered metadata (overlay/disk first, then rootfs) — not rootfs-only,
        // so guest-created files are seen too.
        let kind = match self.layered_metadata(&resolved) {
            Ok(md) => md.kind,
            Err(errno) => return Ok(DispatchOutcome::errno(errno)),
        };
        if kind == RootFsEntryKind::Directory {
            return Ok(DispatchOutcome::errno(LINUX_EISDIR));
        }
        // DAC: truncating a file writes it, so a caller without write permission
        // is EACCES (truncate03 sets euid to nobody and truncates a 0444 file).
        // Root bypasses; `--fs memory` (no real owner/mode) falls through.
        if let Some(errno) = self.may_write(&resolved) {
            return Ok(DispatchOutcome::errno(errno));
        }
        // The host inode is truncated directly: an in-zone copy leaves the
        // zone first, or its older size and pages would be written back over
        // the truncation.
        crate::el1_delegation::recall_path(self.fs, &resolved);
        if context.is_some()
            && let Some(errno) = self.rlimit_fsize_errno(length)
        {
            return Ok(DispatchOutcome::errno(errno));
        }
        // A shrink of a file a shared file window maps is refused by the
        // host size door on the descriptor the rootfs truncates (#1338 A1).
        // Disk-backed: open the real file and ftruncate it. The whole rootfs
        // is materialised on the cap-std scratch under --fs host, so this
        // works for both rootfs and guest-created files. MemoryBackend has no
        // raw fd → EROFS (path-based truncate stays unsupported in-memory).
        match self.fs.rootfs_vfs.truncate_path(&resolved, length as u64) {
            Ok(()) => Ok(DispatchOutcome::Returned { value: 0 }),
            Err(errno) => Ok(DispatchOutcome::errno(errno)),
        }
    }

    /// Rewrite the host file at `path` from a materialized copy, through
    /// the host size door on the object the rewrite opens (#1338 A1):
    /// `Err(ENOSYS)` when the door fences it, and the caller then changes
    /// nothing. Any other failure keeps the rewrite's best-effort contract.
    pub(in crate::dispatch) fn rewrite_materialized(
        &self,
        path: &str,
        bytes: Vec<u8>,
    ) -> Result<(), LinuxErrno> {
        let (_result, fenced) = carrick_vfs::host_size::fenced_during(|| {
            self.fs.rootfs_vfs.set_file_contents(path, bytes)
        });
        if fenced {
            return Err(carrick_abi::LINUX_ENOSYS);
        }
        Ok(())
    }

    /// Apply a change to a materialized copy after its host rewrite was
    /// admitted and applied ([`Self::rewrite_materialized`]): the copy, its
    /// offset and its metadata follow the host file. The one place a
    /// materialized change takes the description a second time.
    pub(in crate::dispatch) fn apply_materialized(
        &self,
        description: &Arc<crate::kernel::FileDescription>,
        change: MaterializedChange,
    ) -> DispatchOutcome {
        let Some(mut open) = crate::kernel::FileDescription::write_for_io(description) else {
            return DispatchOutcome::errno(LINUX_EBADF);
        };
        let OpenDescription::File {
            contents,
            offset,
            metadata,
            ..
        } = &mut *open
        else {
            return DispatchOutcome::errno(LINUX_EBADF);
        };
        let new_len = match change {
            MaterializedChange::Resize(new_len) => new_len,
            MaterializedChange::Zero { start, end } => {
                return zero_file_contents(contents, start, end);
            }
        };
        if let Err(errno) = contents.resize(new_len) {
            return DispatchOutcome::errno(errno);
        }
        let new_len = usize::try_from(new_len).unwrap_or(usize::MAX);
        if *offset > new_len {
            *offset = new_len;
        }
        metadata.size = contents
            .len()
            .ok()
            .and_then(|len| usize::try_from(len).ok())
            .unwrap_or(new_len);
        DispatchOutcome::Returned { value: 0 }
    }

    /// Serialize `OpenDescription::File` writes and writebacks with two-stage
    /// materialized `ftruncate`/`fallocate` on the same description (#2975 r34 P0 #3).
    pub(super) fn lock_materialized_file_write<'d>(
        &self,
        description: &'d crate::kernel::FileDescription,
    ) -> Option<parking_lot::MutexGuard<'d, ()>> {
        let is_materialized = description
            .inspect_kind(|open| matches!(open, OpenDescription::File { .. }))
            .unwrap_or(false);
        if !is_materialized {
            return None;
        }
        #[cfg(test)]
        test_materialized_resize_hook::signal_before_lock();
        let guard = description.common().lock_materialized_resize();
        #[cfg(test)]
        test_materialized_resize_hook::signal_after_lock();
        Some(guard)
    }

    // === Normalized shim-wrappers ===
    // Thin adapters giving each remaining legacy handler the uniform
    // SyscallCtx<M> contract so it can live in the `dispatch_fs`
    // table. The inner fns are unchanged (already tested); these forward
    // `ctx.request` (Copy) and `ctx.memory`. Once every syscall has a
    // wrapper the legacy match in `dispatch()` is deleted and the macro
    // table becomes the single authoritative syscall registry.

    fn flush_fd_by_number(&self, fd: i32) -> Result<Option<HostFdRef>, LinuxErrno> {
        let Some(open_file) = self.open_file(fd) else {
            return if is_stdio_fd(fd) {
                Ok(None)
            } else {
                Err(LINUX_EBADF)
            };
        };
        Ok(Self::host_file_fd_for_flush(&open_file.description))
    }

    fn host_file_fd_for_flush(description: &crate::kernel::FileDescription) -> Option<HostFdRef> {
        let open = crate::kernel::FileDescription::read_for_io(description)?;
        match &*open {
            OpenDescription::HostFile { host_fd, .. } => Some(host_fd.clone()),
            _ => None,
        }
    }

    pub(in crate::dispatch) fn flush_retained_file(
        &self,
        fd: &HostFdRef,
    ) -> Result<(), LinuxErrno> {
        self.fs.host_io.flush(std::os::fd::AsFd::as_fd(fd))
    }

    pub(super) fn host_pipe_read_end_for_pipe_id(&self, pipe_id: u64) -> Option<(i32, HostFd)> {
        let files = self.captured_file_table();
        let table = files.read_open_files();
        for (fd, other) in table.iter() {
            let Some(other_open) = crate::kernel::FileDescription::inspect(&other.description)
            else {
                continue;
            };
            if let OpenDescription::HostPipe {
                host_fd,
                is_read_end: true,
                pipe_id: other_pipe_id,
                ..
            } = &*other_open
                && *other_pipe_id == pipe_id
            {
                return Some((*fd, host_fd.view()));
            }
        }
        None
    }

    /// The host fd backing the WRITE end of the pipe object identified by
    /// `pipe_id`, if one is currently open. Symmetric to
    /// [`Self::host_pipe_read_end_for_pipe_id`]; the userspace `tee` uses it to
    /// restore the source pipe after peeking its buffered bytes on hosts that
    /// lack `tee(2)`.
    #[cfg(not(target_os = "linux"))]
    pub(super) fn host_pipe_write_end_for_pipe_id(&self, pipe_id: u64) -> Option<HostFd> {
        if pipe_id == 0 {
            return None;
        }
        let files = self.captured_file_table();
        let table = files.read_open_files();
        for (_fd, other) in table.iter() {
            let Some(other_open) = crate::kernel::FileDescription::inspect(&other.description)
            else {
                continue;
            };
            if let OpenDescription::HostPipe {
                host_fd,
                is_read_end: false,
                pipe_id: other_pipe_id,
                ..
            } = &*other_open
                && *other_pipe_id == pipe_id
            {
                return Some(host_fd.view());
            }
        }
        None
    }

    pub(in crate::dispatch) fn host_pipe_capacity_state(
        &self,
        base: &OpenDescriptionBase,
        pipe_id: u64,
        is_read_end: bool,
        bidirectional: bool,
        host_fd: i32,
    ) -> Option<(i64, usize)> {
        let queued = if is_read_end || bidirectional {
            host_pipe_readable_bytes(host_fd).ok().unwrap_or(0)
        } else {
            self.host_pipe_read_end_buffered_bytes(pipe_id)
        };
        Some((base.pipe_capacity(), queued))
    }

    pub(in crate::dispatch) fn host_pipe_capacity_room(
        &self,
        pipe_capacity: i64,
        pipe_id: u64,
        is_read_end: bool,
        bidirectional: bool,
        host_fd: i32,
    ) -> Option<usize> {
        let queued = if is_read_end || bidirectional {
            host_pipe_readable_bytes(host_fd).ok().unwrap_or(0)
        } else {
            self.host_pipe_read_end_buffered_bytes(pipe_id)
        };
        super::host_pipe_write_room(pipe_capacity, queued)
    }

    pub(super) fn host_pipe_read_end_buffered_bytes(&self, pipe_id: u64) -> usize {
        let files = self.captured_file_table();
        let table = files.read_open_files();
        for other in table.values() {
            let Some(other_open) = crate::kernel::FileDescription::try_inspect(&other.description)
            else {
                continue;
            };
            if let OpenDescription::HostPipe {
                host_fd,
                is_read_end: true,
                pipe_id: other_pipe_id,
                ..
            } = &*other_open
                && *other_pipe_id == pipe_id
            {
                return host_pipe_readable_bytes(host_fd.raw()).ok().unwrap_or(0)
                    + other.description.common().splice_pushback().lock().len();
            }
        }
        0
    }

    /// True iff `fd` refers to a pipe / socket / character device — kinds with
    /// no `->fsync` file op, so `fsync`/`fdatasync` on them is EINVAL on Linux
    /// (e.g. fdatasync02 on `/dev/null`, which carrick serves as a `HostPipe`).
    /// A directory (dir fsync is valid) and synthetic / in-memory files are a
    /// no-op success, so they return false.
    fn description_lacks_fsync(description: &crate::kernel::FileDescription) -> bool {
        description
            .inspect_kind(|open| {
                ::std::matches!(
                    open,
                    OpenDescription::HostPipe { .. }
                        | OpenDescription::HostSocket { .. }
                        | OpenDescription::InMemorySocket { .. }
                        | OpenDescription::PipeReader { .. }
                        | OpenDescription::PipeWriter { .. }
                        | OpenDescription::SyntheticDevice { .. }
                )
            })
            .unwrap_or(false)
    }

    /// Prepare a sync operation with only the open description's authority.
    /// The caller supplies the execution venue for the resulting host flush.
    pub(in crate::dispatch) fn prepare_file_flush(
        description: &Arc<crate::kernel::FileDescription>,
        operation: carrick_core_abi::host_file::HostFileOp,
    ) -> Result<Option<HostFdRef>, LinuxErrno> {
        use carrick_core_abi::host_file::HostFileOp;
        match operation {
            HostFileOp::Fsync => {
                crate::el1_delegation::recall_if_delegated(description);
                if let Some(errno) = description.common().take_writeback_error() {
                    return Err(errno);
                }
                if Self::description_lacks_fsync(description) {
                    return Err(LINUX_EINVAL);
                }
            }
            HostFileOp::SyncFileRange if Self::description_lacks_sync_file_range(description) => {
                return Err(LINUX_ESPIPE);
            }
            _ => {}
        }
        Ok(Self::host_file_fd_for_flush(description))
    }

    /// Scalar writes stage every guest byte before relinquishing execution.
    /// Writer locking belongs inside the host operation, never across P reacquisition.
    fn write_owned_stdio_sink<M: carrick_guest_mem::CurrentMmMemory>(
        &self,
        cx: &mut super::SyscallCtx<'_, M>,
        fd: i32,
        bytes: Vec<u8>,
        target: Option<Arc<crate::kernel::FileDescription>>,
    ) -> Result<DispatchOutcome, super::DispatchError> {
        if !matches!(fd, 1 | 2) {
            return Ok(DispatchOutcome::errno(LINUX_EBADF));
        }
        if cx.host_wait.is_none() || bytes.is_empty() {
            // A carrier that armed deferral runs the host sink itself, after
            // it has released the dispatcher and stopped-CPU custody (#4034).
            if !bytes.is_empty()
                && let Some(sink) = HostStdioSink::of(&self.io.route(), fd)
            {
                return Ok(self.io.defer_or_write(StdioSinkWork { sink, bytes }));
            }
            return Ok(self.write_stdio_sink(fd, &bytes));
        }
        match self.io.route() {
            StdioRoute::Captured => {
                if fd == 1 {
                    self.io.stdout.lock().extend_from_slice(&bytes);
                } else {
                    self.io.stderr.lock().extend_from_slice(&bytes);
                }
                Ok(DispatchOutcome::returned_len_or_errno(bytes.len()))
            }
            StdioRoute::Inherit(writers) => {
                let Some(pinned) = carrick_host::internal_fd::duplicate_internal_fd(fd) else {
                    return Ok(DispatchOutcome::errno(crate::host_to_linux_errno(
                        get_last_error(),
                    )));
                };
                let pinned = HostFdRef::new(pinned);
                super::resources::stage_write_rearm(
                    cx.kernel,
                    super::net::WriteRearm::new(target),
                )?;
                self.with_host_wait(cx, move || {
                    let _stream = writers.lock_stream(fd);
                    Self::write_all_stdio(pinned.raw(), &bytes)
                })
            }
            StdioRoute::Piped { stdout, stderr } => {
                let writer = if fd == 1 { stdout } else { stderr };
                super::resources::stage_write_rearm(
                    cx.kernel,
                    super::net::WriteRearm::new(target),
                )?;
                self.with_host_wait(cx, move || match writer.write_all(&bytes) {
                    Ok(()) => DispatchOutcome::returned_len_or_errno(bytes.len()),
                    Err(error) => DispatchOutcome::errno(crate::host_to_linux_errno(
                        error.raw_os_error().unwrap_or(libc::EIO),
                    )),
                })
            }
        }
    }

    /// Deliver a bare-stdio write (fd 1/2 with no `OpenDescription`) to the
    /// run's [`StdioSink`]. Reads the route once so no dispatcher lock is held
    /// across the blocking host or caller write.
    pub(super) fn write_stdio_sink(&self, fd: i32, bytes: &[u8]) -> DispatchOutcome {
        #[cfg(feature = "trace-io")]
        if !bytes.is_empty() {
            eprintln!(
                "[IODBG] SINKWRITE fd={fd} n={} bytes={:02x?}",
                bytes.len(),
                &bytes[..bytes.len().min(64)]
            );
        }
        let route = self.io.route();
        if let Some(sink) = HostStdioSink::of(&route, fd) {
            return sink.write(bytes);
        }
        match (route, fd) {
            (StdioRoute::Captured, 1) => self.io.stdout.lock().extend_from_slice(bytes),
            (StdioRoute::Captured, 2) => self.io.stderr.lock().extend_from_slice(bytes),
            _ => return DispatchOutcome::errno(LINUX_EBADF),
        }
        DispatchOutcome::returned_len_or_errno(bytes.len())
    }

    /// A bare fd 1/2 write that already owns its bytes (a native host-file
    /// `Write` record). A carrier that armed deferral gets the host sink
    /// write back and runs it after its dispatcher guard drops (#4034);
    /// otherwise, and for a captured route, it is written in place.
    pub(super) fn write_or_defer_stdio_sink(&self, fd: i32, bytes: &[u8]) -> DispatchOutcome {
        match HostStdioSink::of(&self.io.route(), fd) {
            Some(sink) if !bytes.is_empty() => self.io.defer_or_write(StdioSinkWork {
                sink,
                bytes: bytes.to_vec(),
            }),
            _ => self.write_stdio_sink(fd, bytes),
        }
    }

    /// Prepare a bare fd 1/2 write under the dispatcher. A captured route
    /// completes here (an in-memory append); a host or embedder sink comes
    /// back as owned work for the carrier to run outside its guards (#4034).
    pub(super) fn prepare_stdio_sink(&self, fd: i32, bytes: &[u8]) -> PreparedStdio {
        match HostStdioSink::of(&self.io.route(), fd) {
            Some(sink) if !bytes.is_empty() => PreparedStdio::Sink(StdioSinkWork {
                sink,
                bytes: bytes.to_vec(),
            }),
            _ => PreparedStdio::Done(self.write_stdio_sink(fd, bytes)),
        }
    }

    pub(super) fn stdio_readiness(&self, fd: i32) -> Option<state::StdioReadiness> {
        self.io.stdio_readiness(fd)
    }

    pub(super) fn stdin_readiness_source(&self) -> crate::host_readiness::HostReadinessSource {
        self.io.stdin_readiness_source()
    }

    #[cfg(test)]
    pub(super) fn set_stdin_host_fd_for_test(&self, fd: std::os::fd::OwnedFd) {
        self.io.set_stdin_host_fd_for_test(fd);
    }

    /// Write ALL of `bytes` to an inherited stdio host fd (`StdioSink::Inherit`: the user's tty/pipe),
    /// looping until the whole buffer is queued. The dup2'd stdio pty slave can
    /// be O_NONBLOCK — a line editor that sets stdin non-blocking flips the
    /// SHARED slave description, so stdout/stderr go non-blocking too — and then
    /// a single `write` can short-write or EAGAIN and silently DROP the tail.
    /// That lost busybox ash's post-Enter newline (output ran onto the prompt
    /// line) and the tail of wide `ls` output. Polling for writability on EAGAIN
    /// restores Linux blocking-tty semantics (a tty write completes fully) without
    /// mutating the shared O_NONBLOCK flag the guest may rely on for reads.
    fn write_all_stdio(fd: i32, bytes: &[u8]) -> DispatchOutcome {
        let mut off = 0usize;
        while off < bytes.len() {
            // BLOCKING-IO-OK: a write to the inherited controlling tty/pipe
            // (stdout/stderr); blocking on backpressure is correct, and callers
            // release the route lock before getting here (no dispatcher
            // lock is held across this write).
            // SAFETY: fd is a live inherited stdio fd; we write a sub-slice of `bytes`.
            let n = unsafe {
                ::libc::write(
                    fd,
                    bytes[off..].as_ptr() as *const libc::c_void,
                    bytes.len() - off,
                )
            };
            if n > 0 {
                off += n as usize;
                continue;
            }
            // SAFETY: reading the thread-local errno after a failed libc call.
            let e = get_last_error();
            if e == libc::EINTR {
                continue;
            }
            if e == libc::EAGAIN || e == libc::EWOULDBLOCK {
                // Wait for the slave to drain, then retry — never drop the tail.
                let mut pfd = libc::pollfd {
                    fd,
                    events: libc::POLLOUT,
                    revents: 0,
                };
                // SAFETY: single valid pollfd; blocking wait for writability.
                unsafe { libc::poll(&mut pfd, 1, -1) };
                continue;
            }
            // Hard error: report it if nothing was written, else the partial
            // count (matching write(2)).
            if off == 0 {
                return DispatchOutcome::errno(crate::host_to_linux_errno(e));
            }
            break;
        }
        DispatchOutcome::returned_len_or_errno(off)
    }

    pub(super) fn read_host_pipe_iovecs<M: CurrentMmMemory>(
        context: &crate::kernel::KernelContext,
        memory: &mut M,
        iovecs: &[LinuxIovec],
        target: HostPipeReadTarget<'_>,
    ) -> Result<DispatchOutcome, super::outcome::DispatchError> {
        let mut total = 0i64;
        for iov in iovecs {
            let len = match usize::try_from(iov.iov_len) {
                Ok(len) => len,
                Err(_) => return Ok(DispatchOutcome::errno(LINUX_EINVAL)),
            };
            if len == 0 {
                continue;
            }
            match read_host_pipe(context, memory, iov.iov_base, len, target.clone())? {
                DispatchOutcome::Returned { value } => {
                    total += value;
                    if value == 0 || (value as usize) < len {
                        break;
                    }
                }
                DispatchOutcome::OutputSuspended(mut pending) => {
                    if total > 0 {
                        pending.add_prior_host_read_delivered(total as usize);
                    }
                    return Ok(DispatchOutcome::OutputSuspended(pending));
                }
                _ if total > 0 => return Ok(DispatchOutcome::Returned { value: total }),
                other => return Ok(other),
            }
        }
        Ok(DispatchOutcome::Returned { value: total })
    }

    /// Linux raises SIGPIPE on the writing thread when a write hits a broken
    /// pipe (the read end is closed → EPIPE), in addition to returning EPIPE
    /// (LTP write05). Mark it pending so the runtime delivers it per the
    /// disposition: a handler runs, SIG_DFL terminates, a blocked SIGPIPE stays
    /// pending. Skip the mark when SIGPIPE is ignored (the common case for
    /// pipe/socket-heavy programs) so we don't queue a signal that's discarded.
    pub(crate) fn raise_sigpipe_on_epipe_parts(
        &self,
        kernel: &crate::kernel::KernelContext,
        tid: crate::thread::ThreadId,
        outcome: DispatchOutcome,
    ) -> DispatchOutcome {
        if matches!(&outcome, DispatchOutcome::Errno { errno } if *errno == LINUX_EPIPE)
            && !self.signal_is_ignored(kernel, LINUX_SIGPIPE)
        {
            self.mark_signal_pending(kernel, tid, LINUX_SIGPIPE);
        }
        outcome
    }

    pub(crate) fn raise_sigpipe_on_epipe<M: CurrentMmMemory>(
        &self,
        cx: &SyscallCtx<M>,
        outcome: DispatchOutcome,
    ) -> DispatchOutcome {
        self.raise_sigpipe_on_epipe_parts(cx.kernel, Self::ctx_tid(cx), outcome)
    }

    /// The root bypass shared by [`Self::guest_can_modify_dir`] and
    /// [`Self::guest_sticky_delete_ok`], for callers to test BEFORE paying the
    /// existence probe those checks are conditioned on: for the default root
    /// guest the probe was a full host path walk per `unlink`/`mkdir` whose
    /// answer was then discarded.
    pub(super) fn guest_dac_root_bypass(&self) -> bool {
        self.cred_snapshot().euid.is_root()
    }

    /// Linux DAC: may the calling guest create/remove an entry in directory
    /// `dir_path`? It needs WRITE + EXECUTE (search) on the directory for its
    /// permission class (owner/group/other), evaluated against the
    /// guest-tracked mode + owner xattrs and the guest fs-uid/gid. Root (euid 0
    /// = CAP_DAC_OVERRIDE) always passes; an unknown mode/owner fails OPEN so a
    /// directory carrick has no record for is never wrongly denied. Only bites
    /// when a guest drops to a non-root euid — the default root guest (incl. the
    /// apt/python demos) is unaffected.
    pub(super) fn guest_can_modify_dir(&self, dir_path: &str) -> bool {
        let creds = self.cred_snapshot();
        if creds.euid.is_root() {
            return true;
        }
        let Ok(md) = self.layered_metadata(dir_path) else {
            return true;
        };
        let mode = md.mode & 0o7777;
        let (ouid, ogid) = self
            .fs
            .rootfs_vfs
            .overlay
            .get_owner(dir_path)
            .unwrap_or((carrick_abi::NsUid::ROOT, carrick_abi::NsGid::ROOT));
        let class_bits = if creds.fsuid == ouid {
            mode >> 6
        } else if creds.fsgid == ogid {
            mode >> 3
        } else {
            mode
        } & 0o7;
        // Need both write (2) and execute/search (1).
        class_bits & 0o3 == 0o3
    }

    /// Linux sticky-bit (S_ISVTX) protection for removing `entry_path` from its
    /// parent `dir_path`: in a sticky directory an unprivileged caller may
    /// remove an entry only if it owns the entry OR owns the directory; else
    /// EPERM (LTP rmdir03 case 2). Returns true (allowed) for root, a
    /// non-sticky dir, or unknown ownership (fail open).
    pub(super) fn guest_sticky_delete_ok(&self, dir_path: &str, entry_path: &str) -> bool {
        const S_ISVTX: u32 = 0o1000;
        let creds = self.cred_snapshot();
        if creds.euid.is_root() {
            return true;
        }
        let Ok(md) = self.layered_metadata(dir_path) else {
            return true;
        };
        if md.mode & S_ISVTX == 0 {
            return true; // not sticky → no extra restriction
        }
        let dir_owner = self.fs.rootfs_vfs.overlay.get_owner(dir_path).map(|o| o.0);
        let entry_owner = self
            .fs
            .rootfs_vfs
            .overlay
            .get_owner(entry_path)
            .map(|o| o.0);
        // Allowed only if the caller owns the entry or the directory.
        entry_owner == Some(creds.fsuid) || dir_owner == Some(creds.fsuid)
    }
}

/// What one `fallocate(2)` asks for, decided from its mode alone (#2975 r36
/// P0 1). Carrick serves three modes exactly; every other mode Linux
/// defines is [`FallocateMode::Unserved`], a counted `ENOSYS` before
/// anything changes, never a silent success.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub(in crate::dispatch) enum FallocateMode {
    Served(ServedFallocate),
    /// `FALLOC_FL_COLLAPSE_RANGE` and `FALLOC_FL_INSERT_RANGE` (they shift
    /// bytes), `FALLOC_FL_ZERO_RANGE` (it writes them),
    /// `FALLOC_FL_UNSHARE_RANGE`, `FALLOC_FL_PUNCH_HOLE` without
    /// `FALLOC_FL_KEEP_SIZE`, and every combination of them.
    Unserved,
}

/// A `fallocate(2)` mode Carrick serves exactly, on every kind of file.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub(in crate::dispatch) enum ServedFallocate {
    /// Mode 0: allocate `[offset, offset + len)`, extending the file to at
    /// least `offset + len` bytes; the contents never change.
    Allocate,
    /// `FALLOC_FL_KEEP_SIZE`: preallocate; the size and contents never
    /// change.
    Preallocate,
    /// `FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE`: the range reads back as
    /// zeros; the size never changes.
    PunchHole,
}

impl FallocateMode {
    pub(in crate::dispatch) fn of(mode: u64) -> Self {
        match mode {
            0 => Self::Served(ServedFallocate::Allocate),
            LINUX_FALLOC_FL_KEEP_SIZE => Self::Served(ServedFallocate::Preallocate),
            m if m == LINUX_FALLOC_FL_PUNCH_HOLE | LINUX_FALLOC_FL_KEEP_SIZE => {
                Self::Served(ServedFallocate::PunchHole)
            }
            _ => Self::Unserved,
        }
    }
}

/// A validated `fallocate(2)`: its mode and its byte range, with
/// `offset + len` known to fit `off_t`.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub(in crate::dispatch) struct FallocateRequest {
    pub(in crate::dispatch) mode: FallocateMode,
    pub(in crate::dispatch) offset: u64,
    pub(in crate::dispatch) len: u64,
}

/// A change to a materialized copy, applied after its host rewrite
/// ([`FsView::apply_materialized`]).
pub(in crate::dispatch) enum MaterializedChange {
    /// Resize to this many bytes (`ftruncate`, an allocating `fallocate`).
    Resize(u64),
    /// Zero `[start, end)`, the size unchanged (a hole punch).
    Zero { start: u64, end: u64 },
}

/// Whether a materialized copy's changes are written back to its host file
/// by path: a copy of a rootfs file. Never an anonymous file (a memfd,
/// `O_TMPFILE`), and never a host-backed copy (an unlinked file reopened
/// through /proc/self/fd), which is its own host inode and changes through
/// its own descriptor: a path could name another file, or recreate an
/// unlinked one (#2975 r36).
pub(in crate::dispatch::fs) fn rewrites_by_path(path: &str, contents: &FileContents) -> bool {
    !is_anon_overlay_path(path) && contents.host_backed_fd().is_none()
}

/// Zero `[start, end)` of a materialized copy in place: a served hole punch.
fn zero_file_contents(contents: &mut FileContents, start: u64, end: u64) -> DispatchOutcome {
    let zero_chunk = [0u8; 4096];
    let mut cur = start;
    while cur < end {
        let chunk_len = usize::try_from(end - cur)
            .unwrap_or(usize::MAX)
            .min(zero_chunk.len());
        match contents.write_at(cur, &zero_chunk[..chunk_len]) {
            Ok(0) => break,
            Ok(n) => cur += n as u64,
            Err(errno) => return DispatchOutcome::errno(errno),
        }
    }
    DispatchOutcome::Returned { value: 0 }
}

impl<'a> FsView<'a> {
    define_syscall! {

        fn fallocate_syscall(this, cx, fd: Fd, mode: u64, offset: u64, len: u64) {
            let request = Self::validate_fallocate(mode, offset, len)?;
            if request.mode == FallocateMode::Unserved {
                // A counted refusal: the compat report names the mode.
                cx.reporter.record(crate::compat::CompatEvent::partial_syscall(
                    47,
                    "fallocate",
                    cx.request.args,
                    format!("fallocate mode {mode:#x} is not served (ENOSYS)"),
                ));
            }
            if is_stdio_fd(fd.0) {
                return Ok(DispatchOutcome::errno(LINUX_ESPIPE));
            }
            let Some(open_file) = this.open_file(fd.0) else {
                return Ok(DispatchOutcome::errno(LINUX_EBADF));
            };
            this.fallocate(&open_file.description, request)
        }

        fn ftruncate(this, cx, fd: Fd, length: u64) {

            let fd: Fd = fd;
            let length = i64::from_ne_bytes(length.to_ne_bytes());
            if length < 0 {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            }
            if is_stdio_fd(fd.0) {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            }
            let Some(open_file) = this.open_file(fd.0) else {
                return Ok(DispatchOutcome::errno(LINUX_EBADF));
            };
            // RLIMIT_FSIZE caps the resulting file size — see
            // `rlimit_fsize_errno`. Checked after EBADF so an invalid fd still
            // reports EBADF, matching Linux's argument-validation order.
            if let Some(errno) = this.rlimit_fsize_errno(length) {
                return Ok(DispatchOutcome::errno(errno));
            }
            this.truncate_description(Some(cx.kernel), &open_file.description, length, false)
        }
    }

    pub(in crate::dispatch) fn validate_fallocate(
        mode: u64,
        offset: u64,
        length: u64,
    ) -> Result<FallocateRequest, LinuxErrno> {
        let offset = i64::from_ne_bytes(offset.to_ne_bytes());
        let length = i64::from_ne_bytes(length.to_ne_bytes());
        if mode & !LINUX_FALLOC_FL_SUPPORTED != 0 {
            return Err(LINUX_EINVAL);
        }
        if length <= 0 || offset < 0 {
            return Err(LINUX_EINVAL);
        }
        // The resulting file size (offset + len) must fit the off_t maximum;
        // overflowing the max LFS file size is EFBIG on Linux, not the EINVAL
        // a too-large host ftruncate would yield (fallocate02 cases 7-8 pass
        // offset/len ≈ LLONG_MAX so offset+len overflows i64).
        if offset.checked_add(length).is_none() {
            return Err(LINUX_EFBIG);
        }
        Ok(FallocateRequest {
            mode: FallocateMode::of(mode),
            offset: offset as u64,
            len: length as u64,
        })
    }

    pub(in crate::dispatch) fn fallocate(
        &self,
        description: &Arc<crate::kernel::FileDescription>,
        request: FallocateRequest,
    ) -> Result<DispatchOutcome, DispatchError> {
        let this = self;
        let FallocateRequest { mode, offset, len } = request;
        // A mode no Carrick file serves exactly is a counted ENOSYS before
        // anything changes, never a silent success (#2975 r36 P0 1).
        let FallocateMode::Served(op) = mode else {
            return Ok(DispatchOutcome::errno(carrick_abi::LINUX_ENOSYS));
        };
        let new_size = offset.saturating_add(len);
        // Serialize concurrent two-stage materialized resizes across rewrite
        // and apply on the same open file description (#2975 P0 6).
        #[cfg(test)]
        test_materialized_resize_hook::signal_before_lock();
        let _materialized_resize = description.common().lock_materialized_resize();
        #[cfg(test)]
        test_materialized_resize_hook::signal_after_lock();
        let Some(mut open) = crate::kernel::FileDescription::write_for_io(description) else {
            return Ok(DispatchOutcome::errno(LINUX_EBADF));
        };
        match &mut *open {
            OpenDescription::File {
                path,
                contents,
                metadata,
                writable,
                ..
            } => {
                if !*writable {
                    return Ok(DispatchOutcome::errno(LINUX_EBADF));
                }
                let cur_len = match contents.len() {
                    Ok(l) => l,
                    Err(errno) => return Ok(DispatchOutcome::errno(errno)),
                };
                match op {
                    ServedFallocate::Preallocate => {}
                    ServedFallocate::Allocate => {
                        // memfd seals: an allocating fallocate is blocked only
                        // by F_SEAL_GROW when it extends the file — F_SEAL_WRITE
                        // does NOT block a pure grow (memfd_create01 seals WRITE
                        // then grows via fallocate successfully).
                        if matches!(
                            description.common()
                                .seals()
                                .and_then(carrick_abi::LinuxMemfdSeals::from_bits),
                            Some(s) if s.contains(carrick_abi::LinuxMemfdSeals::GROW)
                        ) && new_size > cur_len
                        {
                            return Ok(DispatchOutcome::errno(LINUX_EPERM));
                        }
                        if !contents.accepts_len(new_size) {
                            return Ok(DispatchOutcome::errno(LINUX_EFBIG));
                        }
                        if rewrites_by_path(path, contents) {
                            // Sync the grown contents to the overlay backing so
                            // a later fstat of the path agrees. The rewrite is
                            // admitted first, through the host size door on the
                            // object it opens, and only then does the copy grow
                            // (#1338 A1): a fenced rewrite changes nothing.
                            let len = usize::try_from(new_size.max(cur_len)).unwrap_or(usize::MAX);
                            let mut vec = vec![0u8; len];
                            let keep = usize::try_from(cur_len).unwrap_or(usize::MAX).min(len);
                            if let Err(errno) = contents.read_at(0, &mut vec[..keep]) {
                                return Ok(DispatchOutcome::errno(errno));
                            }
                            let path = path.clone();
                            drop(open);
                            if let Err(errno) = this.rewrite_materialized(&path, vec) {
                                return Ok(DispatchOutcome::errno(errno));
                            }
                            if new_size <= cur_len {
                                return Ok(DispatchOutcome::Returned { value: 0 });
                            }
                            #[cfg(test)]
                            test_materialized_resize_hook::notify_after_rewrite();
                            return Ok(this.apply_materialized(
                                description,
                                MaterializedChange::Resize(new_size),
                            ));
                        }
                        // Anonymous files (memfd, O_TMPFILE) have no overlay
                        // path to sync.
                        if new_size > cur_len {
                            if let Err(errno) = contents.resize(new_size) {
                                return Ok(DispatchOutcome::errno(errno));
                            }
                            let confirmed_len = match contents.len() {
                                Ok(l) => l,
                                Err(errno) => return Ok(DispatchOutcome::errno(errno)),
                            };
                            metadata.size = usize::try_from(confirmed_len).unwrap_or(metadata.size);
                        }
                    }
                    ServedFallocate::PunchHole => {
                        // A hole punch modifies content, so F_SEAL_WRITE blocks
                        // it (memfd_create01 check_mfd_non_writeable).
                        if let Err(errno) =
                            memfd_seal_write_check(description.common().seals(), 0, 0, 0)
                        {
                            return Ok(DispatchOutcome::errno(errno));
                        }
                        // The punched range reads back as zeros; the apparent
                        // size never changes (KEEP_SIZE is part of the mode).
                        let start = offset.min(cur_len);
                        let end = new_size.min(cur_len);
                        if end <= start {
                            return Ok(DispatchOutcome::Returned { value: 0 });
                        }
                        if let Some(backing) = contents.host_backed_fd() {
                            // A host-backed copy (a memfd, an unlinked file
                            // reopened by /proc/self/fd) is its own host
                            // inode: punch it through the door on that
                            // descriptor, never by rewriting a path (which
                            // would recreate an unlinked name).
                            // SAFETY: the description keeps `backing` open.
                            let backing = unsafe { std::os::fd::BorrowedFd::borrow_raw(backing) };
                            return Ok(
                                match carrick_vfs::host_size::discard(backing, |fd| {
                                    use std::os::fd::AsRawFd as _;
                                    rw::zero_host_file_range(fd.as_raw_fd(), start, end - start)
                                }) {
                                    Ok(Ok(())) => DispatchOutcome::Returned { value: 0 },
                                    Ok(Err(errno)) => DispatchOutcome::errno(errno),
                                    Err(carrick_vfs::host_size::Fenced) => {
                                        DispatchOutcome::errno(carrick_abi::LINUX_ENOSYS)
                                    }
                                },
                            );
                        }
                        if rewrites_by_path(path, contents) {
                            // A materialized copy of a host file: the host
                            // rewrite goes through the size door first, and only
                            // then does the copy change (#2975 r36 P0 1). A
                            // fenced rewrite changes nothing.
                            let len = usize::try_from(cur_len).unwrap_or(usize::MAX);
                            let mut vec = vec![0u8; len];
                            if let Err(errno) = contents.read_at(0, &mut vec) {
                                return Ok(DispatchOutcome::errno(errno));
                            }
                            let zero_from = usize::try_from(start).unwrap_or(len).min(len);
                            let zero_to = usize::try_from(end).unwrap_or(len).min(len);
                            vec[zero_from..zero_to].fill(0);
                            let path = path.clone();
                            drop(open);
                            if let Err(errno) = this.rewrite_materialized(&path, vec) {
                                return Ok(DispatchOutcome::errno(errno));
                            }
                            return Ok(this.apply_materialized(
                                description,
                                MaterializedChange::Zero { start, end },
                            ));
                        }
                        let zeroed = zero_file_contents(contents, start, end);
                        if !matches!(zeroed, DispatchOutcome::Returned { .. }) {
                            return Ok(zeroed);
                        }
                    }
                }
                Ok(DispatchOutcome::Returned { value: 0 })
            }
            OpenDescription::HostFile {
                host_fd, writable, ..
            } => {
                use std::os::fd::AsFd as _;
                if !*writable {
                    return Ok(DispatchOutcome::errno(LINUX_EBADF));
                }
                match op {
                    ServedFallocate::Preallocate => {}
                    ServedFallocate::Allocate => {
                        match carrick_vfs::host_size::extend_to(host_fd.as_fd(), new_size) {
                            Ok(true) => this.invalidate_dentry_host_fd(host_fd.raw()),
                            Ok(false) => {}
                            Err(errno) => {
                                return Ok(DispatchOutcome::errno(crate::host_to_linux_errno(
                                    errno,
                                )));
                            }
                        }
                    }
                    ServedFallocate::PunchHole => {
                        // A hole punch discards a window's pages under its live
                        // leaves: the host size door refuses it on this
                        // descriptor before the host applies it (#1338 A1), and
                        // otherwise applies it inside the door, the one host
                        // operation under the registry (#2975 r36).
                        match carrick_vfs::host_size::discard(host_fd.as_fd(), |fd| {
                            use std::os::fd::AsRawFd as _;
                            rw::zero_host_file_range(fd.as_raw_fd(), offset, len)
                        }) {
                            Ok(Ok(())) => this.invalidate_dentry_host_fd(host_fd.raw()),
                            Ok(Err(errno)) => return Ok(DispatchOutcome::errno(errno)),
                            Err(carrick_vfs::host_size::Fenced) => {
                                return Ok(DispatchOutcome::errno(carrick_abi::LINUX_ENOSYS));
                            }
                        }
                    }
                }
                Ok(DispatchOutcome::Returned { value: 0 })
            }
            OpenDescription::SyntheticFile { .. } | OpenDescription::ProcExecutable { .. } => {
                Ok(DispatchOutcome::errno(LINUX_EROFS))
            }
            OpenDescription::InMemoryFile {
                path,
                contents,
                writable,
                max_size,
                ..
            } => {
                if !*writable {
                    return Ok(DispatchOutcome::errno(LINUX_EBADF));
                }
                match op {
                    ServedFallocate::Preallocate => {}
                    ServedFallocate::PunchHole => {
                        let mut data = contents.write();
                        data.punch_hole(offset as usize, len as usize);
                        this.fs.rootfs_vfs.notify_inode_changed(path, None);
                    }
                    ServedFallocate::Allocate => {
                        if new_size as usize > *max_size {
                            return Ok(DispatchOutcome::errno(LINUX_EFBIG));
                        }
                        let mut data = contents.write();
                        if (new_size as usize) > data.len() {
                            data.set_len(new_size as usize);
                            this.fs.rootfs_vfs.notify_inode_changed(path, None);
                        }
                    }
                }
                Ok(DispatchOutcome::Returned { value: 0 })
            }
            OpenDescription::Directory { .. } => Ok(DispatchOutcome::errno(LINUX_EISDIR)),
            _ => Ok(DispatchOutcome::errno(LINUX_ESPIPE)),
        }
    }

    pub(in crate::dispatch) fn truncate_description(
        &self,
        context: Option<&crate::kernel::KernelContext>,
        description: &Arc<crate::kernel::FileDescription>,
        length: i64,
        allow_readonly_open_trunc: bool,
    ) -> Result<DispatchOutcome, DispatchError> {
        let this = self;
        if length < 0 {
            return Ok(DispatchOutcome::errno(LINUX_EINVAL));
        }
        // Serialize concurrent two-stage materialized resizes across rewrite
        // and apply on the same open file description (#2975 P0 6).
        #[cfg(test)]
        test_materialized_resize_hook::signal_before_lock();
        let _materialized_resize = description.common().lock_materialized_resize();
        #[cfg(test)]
        test_materialized_resize_hook::signal_after_lock();
        // Snapshot the path + new contents in a scope so the borrow drops
        // before we touch this.fs.rootfs_vfs.overlay.
        let writeback: Option<(String, Vec<u8>)>;
        let outcome: DispatchOutcome;
        {
            let Some(mut open) = crate::kernel::FileDescription::write_for_io(description) else {
                return Ok(DispatchOutcome::errno(LINUX_EBADF));
            };
            if open
                .open_path()
                .is_some_and(|path| this.mutation_path_needs_task(context, path))
            {
                return Ok(DispatchOutcome::errno(carrick_abi::LINUX_ENOSYS));
            }
            match &mut *open {
                OpenDescription::File {
                    path,
                    contents,
                    offset,
                    writable,
                    metadata,
                    ..
                } => {
                    if !*writable && !allow_readonly_open_trunc {
                        // RO fd is a valid fd opened the wrong way → EINVAL,
                        // not EBADF (ftruncate03). EBADF is for an invalid fd
                        // (handled by open_file→None above).
                        return Ok(DispatchOutcome::errno(LINUX_EINVAL));
                    }
                    if allow_readonly_open_trunc && contents.is_immutable_lower() {
                        return Ok(DispatchOutcome::errno(LINUX_EROFS));
                    }
                    if !contents.accepts_len(length as u64) {
                        return Ok(DispatchOutcome::errno(LINUX_EFBIG));
                    }
                    let cur_len = match contents.len() {
                        Ok(l) => l,
                        Err(errno) => return Ok(DispatchOutcome::errno(errno)),
                    };
                    let new_len = length as usize;
                    // memfd resize seals: F_SEAL_SHRINK blocks shrink,
                    // F_SEAL_GROW blocks grow (memfd_create01).
                    if let Err(errno) = memfd_seal_resize_check(
                        description.common().seals(),
                        new_len,
                        usize::try_from(cur_len).unwrap_or(usize::MAX),
                    ) {
                        return Ok(DispatchOutcome::errno(errno));
                    }
                    if rewrites_by_path(path, contents) {
                        // Its writeback rewrites the host file by path from
                        // this copy. The rewrite is admitted first, through
                        // the host size door on the object it opens, and
                        // only then does the copy change (#1338 A1): a
                        // fenced rewrite leaves the copy, its offset and its
                        // metadata untouched.
                        let mut vec = vec![0u8; new_len];
                        let keep = new_len.min(usize::try_from(cur_len).unwrap_or(usize::MAX));
                        if let Err(errno) = contents.read_at(0, &mut vec[..keep]) {
                            return Ok(DispatchOutcome::errno(errno));
                        }
                        let path = path.clone();
                        drop(open);
                        if let Err(errno) = this.rewrite_materialized(&path, vec) {
                            return Ok(DispatchOutcome::errno(errno));
                        }
                        #[cfg(test)]
                        test_materialized_resize_hook::notify_after_rewrite();
                        return Ok(this.apply_materialized(
                            description,
                            MaterializedChange::Resize(length as u64),
                        ));
                    }
                    if !*writable
                        && allow_readonly_open_trunc
                        && length == 0
                        && let Some(raw_fd) = contents.host_backed_fd()
                    {
                        // SAFETY: `raw_fd` is owned by `contents` while `open` is held.
                        let borrowed = unsafe { std::os::fd::BorrowedFd::borrow_raw(raw_fd) };
                        if let Err(errno) = carrick_vfs::host_size::truncate_fd_to_zero(borrowed) {
                            return Ok(DispatchOutcome::errno(crate::host_to_linux_errno(errno)));
                        }
                        this.fs.truncate_host_sparse_extents(raw_fd, 0);
                        this.invalidate_dentry_host_fd(raw_fd);
                    } else if let Err(errno) = contents.resize(length as u64) {
                        return Ok(DispatchOutcome::errno(errno));
                    }
                    if *offset > new_len {
                        *offset = new_len;
                    }
                    let confirmed_len = match contents.len() {
                        Ok(l) => l,
                        Err(errno) => return Ok(DispatchOutcome::errno(errno)),
                    };
                    metadata.size = usize::try_from(confirmed_len).unwrap_or(new_len);
                    writeback = None;
                    outcome = DispatchOutcome::Returned { value: 0 };
                }
                OpenDescription::InMemoryFile {
                    path,
                    contents,
                    offset,
                    writable,
                    max_size,
                    ..
                } => {
                    if !*writable && !allow_readonly_open_trunc {
                        return Ok(DispatchOutcome::errno(LINUX_EINVAL));
                    }
                    if length as usize > *max_size {
                        return Ok(DispatchOutcome::errno(LINUX_EFBIG));
                    }
                    let new_len = length as usize;
                    let mut data = contents.write();
                    data.set_len(new_len);
                    if *offset > new_len {
                        *offset = new_len;
                    }
                    this.fs.rootfs_vfs.notify_inode_changed(path, None);
                    writeback = None;
                    outcome = DispatchOutcome::Returned { value: 0 };
                }
                OpenDescription::HostFile {
                    host_fd,
                    writable,
                    metadata,
                    ..
                } => {
                    if !*writable && !allow_readonly_open_trunc {
                        // RO fd → EINVAL (ftruncate03), not EBADF.
                        return Ok(DispatchOutcome::errno(LINUX_EINVAL));
                    }
                    if allow_readonly_open_trunc
                        && host_fd.private_file_source()
                            == carrick_guest_mem::PrivateFileSource::ImmutableLower
                    {
                        return Ok(DispatchOutcome::errno(LINUX_EROFS));
                    }
                    // Real fd: ftruncate the kernel file directly (the
                    // change is visible across fork), through the host size
                    // door: a shrink of a file a shared file window maps is
                    // a counted ENOSYS before the host applies it (#1338 A1).
                    use std::os::fd::AsFd as _;
                    let resize_res = if !*writable && allow_readonly_open_trunc && length == 0 {
                        carrick_vfs::host_size::truncate_fd_to_zero(host_fd.as_fd())
                    } else {
                        carrick_vfs::host_size::resize(host_fd.as_fd(), length as u64)
                    };
                    if let Err(errno) = resize_res {
                        return Ok(DispatchOutcome::errno(crate::host_to_linux_errno(errno)));
                    }
                    metadata.size = length as usize;
                    this.fs
                        .truncate_host_sparse_extents(host_fd.raw(), length as u64);
                    this.invalidate_dentry_host_fd(host_fd.raw());
                    return Ok(DispatchOutcome::Returned { value: 0 });
                }
                OpenDescription::SyntheticFile { .. } => {
                    return Ok(DispatchOutcome::errno(LINUX_EBADF));
                }
                OpenDescription::ProcExecutable { .. } => {
                    return Ok(DispatchOutcome::errno(LINUX_EBADF));
                }
                OpenDescription::Directory { .. } => {
                    return Ok(DispatchOutcome::errno(LINUX_EISDIR));
                }
                _ => {
                    return Ok(DispatchOutcome::errno(LINUX_EINVAL));
                }
            }
        }
        if let Some((path, contents)) = writeback {
            let _ = this.fs.rootfs_vfs.set_file_contents(&path, contents);
        }
        Ok(outcome)
    }

    define_syscall! {
        fn sync(this, cx) {

            this.with_host_wait(cx, || {
                this.fs.host_io.sync();
            })?;
            Ok(DispatchOutcome::Returned { value: 0 })

        }

        fn syncfs(this, cx, fd: Fd) {

            let fd: Fd = fd;
            if !this.fd_is_valid(fd.0) {
                return Ok(DispatchOutcome::errno(LINUX_EBADF));
            }
            let host_fd = this.flush_fd_by_number(fd.0)?;
            if let Some(host_fd) = host_fd
                && let Err(errno) = this.with_host_wait(cx, || this.fs.host_io.flush(std::os::fd::AsFd::as_fd(&host_fd)))? {
                    return Ok(DispatchOutcome::errno(errno));
                }
            Ok(DispatchOutcome::Returned { value: 0 })

        }


        fn sys_truncate(this, cx, path: GuestPtr, length: u64) {

            this.truncate(cx.kernel, path, length, &*cx.memory)

        }

        fn fsync(this, cx, fd: Fd) {
            this.flush_fd_for_syscall(cx, fd, carrick_core_abi::host_file::HostFileOp::Fsync)
        }

        fn sync_file_range(this, cx, fd: Fd, offset: u64, nbytes: u64, flags: u64) {
            Self::validate_sync_file_range(offset, nbytes, flags)?;
            this.flush_fd_for_syscall(cx, fd, carrick_core_abi::host_file::HostFileOp::SyncFileRange)
        }

        /// `cachestat(fd, cstat_range, cstat, flags)`: page-cache stats for a
        /// file range. macOS exposes no per-page cache map, so carrick reports
        /// every in-range, in-file page as cached (nr_cache) and nothing
        /// evicted/dirty/in-writeback — which for a populated file matches
        /// Linux's observable result and the LTP cachestat02 invariant
        /// `nr_cache + nr_evicted == num_pages`. flags!=0 → EINVAL; bad/
        /// non-cache-backed fd → EBADF; bad pointers → EFAULT. Was ENOSYS.
        fn cachestat(this, cx, fd: Fd, cstat_range: GuestPtr, cstat: GuestPtr, flags: u64) {
            let fd: Fd = fd;
            if flags != 0 {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            }
            let Some(open_file) = this.open_file(fd.0) else {
                return Ok(DispatchOutcome::errno(LINUX_EBADF));
            };
            let file_size: u64 = {
                let Some(open) = crate::kernel::FileDescription::read_for_io(&open_file.description) else {
                    return Ok(DispatchOutcome::errno(LINUX_EBADF));
                };
                match &*open {
                    OpenDescription::HostFile { host_fd, .. } => {
                        let mut st: libc::stat = unsafe { core::mem::zeroed() };
                        if unsafe { libc::fstat(host_fd.raw(), &mut st) } != 0 {
                            return Ok(DispatchOutcome::errno(LINUX_EBADF));
                        }
                        st.st_size.max(0) as u64
                    }
                    OpenDescription::File { contents, .. } => match contents.len() {
                        Ok(len) => len,
                        Err(errno) => return Ok(DispatchOutcome::errno(errno)),
                    },
                    OpenDescription::SyntheticFile { contents, .. } => contents.len() as u64,
                    OpenDescription::ProcExecutable { executable, .. } => {
                        match executable.source().read_all() {
                            Ok(contents) => contents.len() as u64,
                            Err(_) => {
                                return Ok(DispatchOutcome::errno(crate::linux_abi::LINUX_EIO));
                            }
                        }
                    }
                    // cachestat needs a page-cache-backed fd (regular file /
                    // shmem); anything else has no cache → EBADF.
                    _ => return Ok(DispatchOutcome::errno(LINUX_EBADF)),
                }
            };
            let memory = &mut *cx.memory;
            let range = memory.read_bytes(cstat_range.0, 16)?;
            let off = u64::from_le_bytes(range[0..8].try_into().unwrap_or([0; 8]));
            let len = u64::from_le_bytes(range[8..16].try_into().unwrap_or([0; 8]));
            let page = crate::linux_abi::LINUX_PAGE_SIZE;
            let end = off.saturating_add(len).min(file_size);
            let nr_cache = if off >= end {
                0u64
            } else {
                end.div_ceil(page) - off / page
            };
            // struct cachestat: nr_cache, nr_dirty, nr_writeback, nr_evicted,
            // nr_recently_evicted (5 × u64). Only nr_cache is non-zero.
            let mut cs = [0u8; 40];
            cs[0..8].copy_from_slice(&nr_cache.to_le_bytes());
            Ok(Self::copyout_bytes(
                cx.kernel,
                memory,
                cstat.0,
                &cs,
                DispatchOutcome::Returned { value: 0 },
            ))
        }

        fn fdatasync(this, cx, fd: Fd) {
            this.flush_fd_for_syscall(cx, fd, carrick_core_abi::host_file::HostFileOp::Fsync)
        }

    }
    pub(in crate::dispatch) fn validate_sync_file_range(
        offset: u64,
        length: u64,
        flags: u64,
    ) -> Result<(), LinuxErrno> {
        // SYNC_FILE_RANGE_WAIT_BEFORE(1) | WRITE(2) | WAIT_AFTER(4).
        const VALID_FLAGS: u64 = 0x1 | 0x2 | 0x4;
        if flags & !VALID_FLAGS != 0 {
            return Err(LINUX_EINVAL);
        }
        let offset_i = offset as i64;
        let length_i = length as i64;
        if offset_i < 0 || length_i < 0 || offset_i.checked_add(length_i).is_none() {
            return Err(LINUX_EINVAL);
        }
        Ok(())
    }

    fn description_lacks_sync_file_range(description: &crate::kernel::FileDescription) -> bool {
        description
            .inspect_kind(|open| {
                ::std::matches!(
                    open,
                    OpenDescription::SyntheticDevice { .. }
                        | OpenDescription::HostPipe { .. }
                        | OpenDescription::HostSocket { .. }
                        | OpenDescription::PipeReader { .. }
                        | OpenDescription::PipeWriter { .. }
                        | OpenDescription::EventFd { .. }
                        | OpenDescription::TimerFd { .. }
                        | OpenDescription::Epoll { .. }
                        | OpenDescription::Pidfd { .. }
                        | OpenDescription::Inotify { .. }
                        | OpenDescription::Fanotify { .. }
                        | OpenDescription::SignalFd { .. }
                        | OpenDescription::FsContext { .. }
                        | OpenDescription::Mqueue { .. }
                        | OpenDescription::BpfMap { .. }
                        | OpenDescription::BpfProg { .. }
                        | OpenDescription::Netlink { .. }
                )
            })
            .unwrap_or(false)
    }

    fn flush_fd_for_syscall<M: CurrentMmMemory>(
        &self,
        cx: &mut SyscallCtx<'_, M>,
        fd: Fd,
        op: carrick_core_abi::host_file::HostFileOp,
    ) -> Result<DispatchOutcome, DispatchError> {
        use carrick_core_abi::host_file::HostFileOp;
        let Some(open_file) = self.open_file(fd.0) else {
            return Ok(if op == HostFileOp::Fsync && is_stdio_fd(fd.0) {
                DispatchOutcome::Returned { value: 0 }
            } else {
                DispatchOutcome::errno(LINUX_EBADF)
            });
        };
        if let Some(host_fd) = Self::prepare_file_flush(&open_file.description, op)?
            && let Err(errno) = self.with_host_wait(cx, || self.flush_retained_file(&host_fd))?
            && op != HostFileOp::SyncFileRange
        {
            return Ok(DispatchOutcome::errno(errno));
        }
        Ok(DispatchOutcome::Returned { value: 0 })
    }
}

macro_rules! forward_fs_handlers {
    ($( $handler:ident ),* $(,)?) => {
        impl $crate::dispatch::SyscallDispatcher {
            $(
                #[inline]
                pub(crate) fn $handler<M: CurrentMmMemory>(
                    &self,
                    cx: &mut SyscallCtx<M>,
                ) -> Result<DispatchOutcome, DispatchError> {
                    self.fs_view().$handler(cx)
                }
            )*
        }
    };
}

forward_fs_handlers! {
    io_setup,
    io_destroy,
    io_submit,
    io_cancel,
    io_getevents,
    getcwd,
    dup,
    dup3,
    dup2,
    x86_stat,
    x86_fstat,
    x86_lstat,
    x86_newfstatat,
    inotify_init1,
    inotify_add_watch,
    inotify_rm_watch,
    ioctl,
    flock,
    mknodat,
    ftruncate,
    fallocate_syscall,
    faccessat,
    mkdirat,
    unlinkat,
    symlinkat,
    linkat,
    renameat,
    chdir,
    fchdir,
    chroot,
    fchmod,
    fchmodat,
    fchmodat2,
    fchownat,
    fchown,
    openat,
    close,
    pipe2,
    getdents64,
    lseek,
    read,
    write_dispatch,
    readv,
    writev_dispatch,
    pread64,
    pwrite64_dispatch,
    preadv,
    pwritev_dispatch,
    readlinkat,
    newfstatat,
    fstat,
    sync,
    fsync,
    fdatasync,
    utimensat,
    fanotify_init,
    fanotify_mark,
    name_to_handle_at,
    syncfs,
    sync_file_range,
    cachestat,
    renameat2,
    memfd_create,
    memfd_secret,
    copy_file_range,
    statx,
    close_range,
    openat2,
    faccessat2,
    sys_setxattr_path,
    sys_lsetxattr_path,
    sys_setxattr_fd,
    sys_getxattr_path,
    sys_lgetxattr_path,
    sys_getxattr_fd,
    sys_listxattr_path,
    sys_llistxattr_path,
    sys_listxattr_fd,
    sys_removexattr_path,
    sys_lremovexattr_path,
    sys_removexattr_fd,
    sys_statfs,
    sys_fstatfs,
    sys_truncate,
}

#[allow(dead_code)]
impl SyscallDispatcher {
    #[inline]
    pub(crate) fn fcntl<M: CurrentMmMemory>(
        &self,
        cx: &mut super::MutationSyscallCtx<M>,
    ) -> Result<DispatchOutcome, DispatchError> {
        self.fs_view().fcntl(cx)
    }

    #[inline]
    pub(crate) fn invalidate_dentry_host_fd(&self, raw_fd: i32) {
        self.fs_view().invalidate_dentry_host_fd(raw_fd);
    }

    #[inline]
    pub(crate) fn open_file(&self, fd: i32) -> Option<super::fd_table::OpenFile> {
        self.fs_view().open_file(fd)
    }

    #[inline]
    pub(crate) fn fd_is_valid(&self, fd: i32) -> bool {
        self.fs_view().fd_is_valid(fd)
    }

    #[inline]
    pub(in crate::dispatch) fn install_fd(
        &self,
        description: OpenDescription,
        fd_flags: u64,
    ) -> DispatchOutcome {
        self.fs_view().install_fd(description, fd_flags)
    }

    #[inline]
    pub(crate) fn install_fd_at_or_above(
        &self,
        min_fd: i32,
        open_file: super::fd_table::OpenFile,
    ) -> Result<i32, super::fd_table::OpenFile> {
        self.fs_view().install_fd_at_or_above(min_fd, open_file)
    }

    #[inline]
    pub(crate) fn install_fd_pair_at_or_above(
        &self,
        min_fd: i32,
        first: super::fd_table::OpenFile,
        second: super::fd_table::OpenFile,
    ) -> Result<(i32, i32), (super::fd_table::OpenFile, super::fd_table::OpenFile)> {
        self.fs_view()
            .install_fd_pair_at_or_above(min_fd, first, second)
    }

    #[inline]
    pub(in crate::dispatch) fn install_fd_with_common(
        &self,
        description: OpenDescription,
        common: Arc<crate::kernel::DescriptionCommon>,
        fd_flags: u64,
    ) -> DispatchOutcome {
        self.fs_view()
            .install_fd_with_common(description, common, fd_flags)
    }

    #[inline]
    pub(in crate::dispatch) fn install_fd_with_status_flags(
        &self,
        description: OpenDescription,
        status_flags: u64,
        fd_flags: u64,
    ) -> DispatchOutcome {
        self.fs_view()
            .install_fd_with_status_flags(description, status_flags, fd_flags)
    }

    #[inline]
    pub(crate) fn duplicate_fd(&self, oldfd: i32, min_fd: i32, flags: u64) -> DispatchOutcome {
        self.fs_view().duplicate_fd(oldfd, min_fd, flags)
    }

    #[inline]
    pub(crate) fn note_fd_closed(&self, fd: i32) {
        self.fs_view().note_fd_closed(fd);
    }

    #[inline]
    pub(crate) fn open_fd_numbers(&self) -> Vec<i32> {
        self.fs_view().open_fd_numbers()
    }

    #[inline]
    pub(crate) fn fd_table_contains(&self, fd: i32) -> bool {
        self.fs_view().fd_table_contains(fd)
    }

    #[inline]
    pub(crate) fn fd_stat_record(&self, fd: i32) -> Result<StatRecord, LinuxErrno> {
        self.fs_view().fd_stat_record(fd)
    }

    #[inline]
    pub(crate) fn nofile_limit(&self) -> i32 {
        self.fs_view().nofile_limit()
    }

    #[inline]
    pub(crate) fn clear_closed_stdio(&self, fd: i32) {
        self.fs_view().clear_closed_stdio(fd);
    }

    #[inline]
    pub(crate) fn stdio_is_closed(&self, fd: i32) -> bool {
        self.fs_view().stdio_is_closed(fd)
    }

    #[inline]
    pub(crate) fn resolve_at_path(&self, dirfd: u64, path: &str) -> Result<String, LinuxErrno> {
        self.fs_view().resolve_at_path(dirfd, path)
    }

    #[inline]
    pub(crate) fn record_fd_open_path(&self, fd: i32, path: String) {
        self.fs_view().record_fd_open_path(fd, path);
    }

    #[inline]
    pub(crate) fn lookup_recorded_fd_open_path(&self, fd: i32) -> Option<String> {
        self.fs_view().lookup_recorded_fd_open_path(fd)
    }

    #[inline]
    pub(crate) fn write_shared_supported(&self, fd: i32) -> bool {
        self.fs_view().write_shared_supported(fd)
    }

    #[inline]
    pub(crate) fn canonicalize_following(&self, path: &str) -> Result<String, LinuxErrno> {
        self.fs_view().canonicalize_following(path)
    }

    #[inline]
    pub(crate) fn layered_metadata(&self, path: &str) -> Result<RootFsMetadata, LinuxErrno> {
        self.fs_view().layered_metadata(path)
    }

    #[inline]
    pub(crate) fn layered_lstat(&self, path: &str) -> Result<RootFsMetadata, LinuxErrno> {
        self.fs_view().layered_lstat(path)
    }

    #[inline]
    pub(crate) fn host_file_fd_for_flush(&self, fd: i32) -> Result<Option<HostFdRef>, LinuxErrno> {
        self.fs_view().flush_fd_by_number(fd)
    }

    #[inline]
    pub(crate) fn open_at_path_string(
        &self,
        context: &crate::kernel::KernelContext,
        registry: Option<&crate::thread::ThreadRegistry>,
        args: OpenAtArgs<'_>,
        reporter: &CompatReporter,
    ) -> Result<DispatchOutcome, DispatchError> {
        self.fs_view()
            .open_at_path_string(context, registry, args, reporter)
    }

    #[inline]
    pub(in crate::dispatch) fn dnotify_register(
        &self,
        context: &crate::kernel::KernelContext,
        fd: i32,
        mask: LinuxDnotifyMask,
        tid: crate::thread::ThreadId,
    ) -> Result<(), LinuxErrno> {
        self.fs_view().dnotify_register(context, fd, mask, tid)
    }

    #[inline]
    pub(in crate::dispatch) fn dnotify_attrib(
        &self,
        context: &crate::kernel::KernelContext,
        path: &str,
    ) {
        self.fs_view().dnotify_attrib(context, path);
    }

    #[inline]
    pub(in crate::dispatch) fn regular_host_file_fd(&self, fd: i32) -> Option<HostFd> {
        self.fs_view().regular_host_file_fd(fd)
    }

    #[inline]
    pub(in crate::dispatch) fn regular_host_file_write_fd(&self, fd: i32) -> Option<HostFd> {
        self.fs_view().regular_host_file_write_fd(fd)
    }

    #[inline]
    pub(in crate::dispatch) fn host_socket_fd(&self, fd: i32) -> Option<HostFd> {
        self.fs_view().host_socket_fd(fd)
    }

    #[inline]
    pub(in crate::dispatch) fn bare_stdio_description(
        &self,
        fd: i32,
    ) -> Result<Arc<crate::kernel::FileDescription>, LinuxErrno> {
        self.fs_view().bare_stdio_description(fd)
    }

    #[inline]
    pub(in crate::dispatch) fn discard_splice_pushback_if_final(&self, guest_fd: i32) {
        self.fs_view().discard_splice_pushback_if_final(guest_fd);
    }

    #[inline]
    pub(in crate::dispatch) fn staged_splice_pipe_bytes(&self, guest_fd: i32) -> usize {
        self.fs_view().staged_splice_pipe_bytes(guest_fd)
    }

    #[inline]
    pub(in crate::dispatch) fn staged_splice_description_bytes(
        &self,
        id: crate::kernel::FileDescriptionId,
    ) -> usize {
        self.fs_view().staged_splice_description_bytes(id)
    }

    #[inline]
    pub(in crate::dispatch) fn host_pipe_capacity_room(
        &self,
        pipe_capacity: i64,
        pipe_id: u64,
        is_read_end: bool,
        bidirectional: bool,
        host_fd: i32,
    ) -> Option<usize> {
        self.fs_view().host_pipe_capacity_room(
            pipe_capacity,
            pipe_id,
            is_read_end,
            bidirectional,
            host_fd,
        )
    }

    #[inline]
    pub(in crate::dispatch) fn stage_splice_bytes_for_description(
        &self,
        description: &Arc<crate::kernel::FileDescription>,
        bytes: Vec<u8>,
    ) {
        self.fs_view()
            .stage_splice_bytes_for_description(description, bytes);
    }

    #[inline]
    pub(crate) fn raise_sigpipe_on_epipe<M: CurrentMmMemory>(
        &self,
        cx: &SyscallCtx<M>,
        outcome: DispatchOutcome,
    ) -> DispatchOutcome {
        self.fs_view().raise_sigpipe_on_epipe(cx, outcome)
    }

    #[inline]
    pub(crate) fn stamp_new_node_owner(&self, path: &str, node_mode: u32) {
        self.fs_view().stamp_new_node_owner(path, node_mode);
    }

    #[inline]
    pub fn check_exec_source(
        &self,
        path: &str,
        source: &crate::dispatch::executable_authority::ExecSource,
    ) -> Result<(), LinuxErrno> {
        self.fs_view().check_exec_source(path, source)
    }

    #[inline]
    pub(crate) fn check_exec_target(&self, path: &str) -> Result<(), LinuxErrno> {
        self.fs_view().check_exec_target(path)
    }

    #[inline]
    pub(crate) fn validate_directory_search_as(
        &self,
        path: &str,
        target_uid: carrick_abi::NsUid,
        target_gid: carrick_abi::NsGid,
        target_groups: &[carrick_abi::NsGid],
    ) -> Result<String, LinuxErrno> {
        self.fs_view()
            .validate_directory_search_as(path, target_uid, target_gid, target_groups)
    }

    #[inline]
    pub(in crate::dispatch) fn openat2_anchor_for_dirfd(
        &self,
        dirfd: u64,
    ) -> Result<String, LinuxErrno> {
        self.fs_view().openat2_anchor_for_dirfd(dirfd)
    }

    #[inline]
    pub(in crate::dispatch) fn fasync_pipe_id_for_open_file(
        &self,
        open_file: &super::fd_table::OpenFile,
    ) -> Option<u64> {
        self.fs_view().fasync_pipe_id_for_open_file(open_file)
    }

    #[inline]
    pub(in crate::dispatch) fn dnotify_close_fd(&self, fd: i32) {
        self.fs_view().dnotify_close_fd(fd);
    }

    #[inline]
    pub(in crate::dispatch) fn inotify_close_for_fd(&self, fd: i32) {
        self.fs_view().inotify_close_for_fd(fd);
    }

    #[inline]
    pub(in crate::dispatch) fn fanotify_close_for_fd(
        &self,
        context: &crate::kernel::KernelContext,
        fd: i32,
    ) {
        self.fs_view().fanotify_close_for_fd(context, fd);
    }

    #[inline]
    pub fn fanotify_notify_exec(&self, path: &str) {
        self.fs_view().fanotify_notify_exec(path);
    }

    #[inline]
    pub(in crate::dispatch) fn release_hvpatch_classic_record_locks(
        &self,
        owner: crate::kernel::TaskKey,
        open_file: &super::fd_table::OpenFile,
    ) {
        self.fs_view()
            .release_hvpatch_classic_record_locks(owner, open_file);
    }

    #[inline]
    pub(crate) fn path_stat_record(
        &self,
        context: &crate::kernel::KernelContext,
        dirfd: u64,
        path: &str,
        flags: u64,
    ) -> Result<StatRecord, DispatchError> {
        self.fs_view().path_stat_record(context, dirfd, path, flags)
    }

    #[inline]
    pub(crate) fn try_immutable_lower_absolute_open(
        &self,
        dirfd: u64,
        path: &str,
        flags: u64,
        reservation: &mut Option<crate::kernel::objects::FileSlotReservation>,
    ) -> Option<DispatchOutcome> {
        self.fs_view()
            .try_immutable_lower_absolute_open(dirfd, path, flags, reservation)
    }

    #[inline]
    pub(in crate::dispatch) fn host_pipe_read_fd(&self, fd: i32) -> Option<HostFd> {
        self.fs_view().host_pipe_read_fd(fd)
    }

    #[inline]
    pub(in crate::dispatch) fn stage_splice_pipe_bytes_owned(&self, guest_fd: i32, bytes: Vec<u8>) {
        self.fs_view()
            .stage_splice_pipe_bytes_owned(guest_fd, bytes);
    }

    #[inline]
    pub(in crate::dispatch) fn take_splice_pipe_bytes(
        &self,
        guest_fd: i32,
        host_fd: HostFd,
        host_fd_owner: Option<HostFdRef>,
        count: usize,
        nonblocking: bool,
    ) -> Result<Result<Vec<u8>, DispatchOutcome>, DispatchError> {
        self.fs_view()
            .take_splice_pipe_bytes(guest_fd, host_fd, host_fd_owner, count, nonblocking)
    }

    #[inline]
    pub(in crate::dispatch) fn host_pipe_pipe_id(&self, fd: i32) -> Option<u64> {
        self.fs_view().host_pipe_pipe_id(fd)
    }

    #[inline]
    pub(in crate::dispatch) fn splice_pipe_write_room(&self, fd: i32) -> Option<usize> {
        self.fs_view().splice_pipe_write_room(fd)
    }

    #[inline]
    pub(in crate::dispatch) fn splice_host_output_wait(
        &self,
        fd: i32,
        host_fd: i32,
        events: i16,
        owner: Option<HostFdRef>,
        nonblocking: bool,
    ) -> DispatchOutcome {
        self.fs_view()
            .splice_host_output_wait(fd, host_fd, events, owner, nonblocking)
    }

    #[inline]
    pub(crate) fn splice_source_not_readable(&self, fd: i32) -> bool {
        self.fs_view().splice_source_not_readable(fd)
    }

    #[inline]
    pub(crate) fn try_trusted_dirfd_openat(
        &self,
        dirfd: u64,
        path: &str,
        flags: u64,
        reservation: &mut Option<crate::kernel::objects::FileSlotReservation>,
    ) -> Option<DispatchOutcome> {
        self.fs_view()
            .try_trusted_dirfd_openat(dirfd, path, flags, reservation)
    }

    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub(super) fn try_vfs_open(
        &self,
        context: &crate::kernel::KernelContext,
        registry: Option<&crate::thread::ThreadRegistry>,
        path: &str,
        access: u64,
        flags: u64,
        create_mode: u32,
        reservation: Option<crate::kernel::objects::FileSlotReservation>,
    ) -> VfsOpenAttempt {
        self.fs_view().try_vfs_open(
            &mut OpenSink::Task {
                context,
                registry,
                reservation,
            },
            path,
            access,
            flags,
            create_mode,
        )
    }

    #[inline]
    pub(crate) fn reserve_slot_at_or_above(
        &self,
        min_fd: i32,
    ) -> Result<crate::kernel::objects::FileSlotReservation, carrick_abi::LinuxErrno> {
        self.fs_view().reserve_slot_at_or_above(min_fd)
    }

    #[inline]
    pub(in crate::dispatch) fn install_reserved_fd(
        &self,
        reservation: crate::kernel::objects::FileSlotReservation,
        open_file: OpenFile,
    ) -> Result<i32, LinuxErrno> {
        self.fs_view().install_reserved_fd(reservation, open_file)
    }

    #[inline]
    pub(in crate::dispatch) fn install_admitted_open_file(
        &self,
        reservation: &mut Option<crate::kernel::objects::FileSlotReservation>,
        open_file: OpenFile,
    ) -> Result<i32, LinuxErrno> {
        self.fs_view()
            .install_admitted_open_file(reservation, open_file)
    }

    #[inline]
    pub(in crate::dispatch) fn open_fifo_nonblock(
        &self,
        path: &str,
        access_idx: u32,
    ) -> Option<i32> {
        self.fs_view()
            .fs
            .rootfs_vfs
            .overlay
            .open_fifo_nonblock(path, access_idx)
    }

    #[inline]
    pub(in crate::dispatch) fn close_fd_for_internal_rollback(&self, fd: i32) {
        self.fs_view().close_fd_for_internal_rollback(fd);
    }

    #[inline]
    pub(super) fn setxattr(
        &self,
        memory: &mut impl CurrentMmMemory,
        target: XattrTarget,
        name_ptr: GuestPtr,
        value_ptr: GuestPtr,
        size: u64,
        flags: u64,
    ) -> Result<DispatchOutcome, DispatchError> {
        self.fs_view()
            .setxattr(memory, target, name_ptr, value_ptr, size, flags)
    }
}

#[cfg(test)]
pub(in crate::dispatch) mod test_materialized_resize_hook {
    use std::cell::RefCell;
    use std::sync::mpsc;

    struct Hook {
        entered: mpsc::SyncSender<()>,
        proceed: mpsc::Receiver<()>,
    }

    thread_local! {
        static AFTER_REWRITE: RefCell<Option<Hook>> = const { RefCell::new(None) };
        static BEFORE_LOCK: RefCell<Option<mpsc::SyncSender<()>>> = const { RefCell::new(None) };
        static AFTER_LOCK: RefCell<Option<mpsc::SyncSender<()>>> = const { RefCell::new(None) };
    }

    pub(in crate::dispatch) fn install(entered: mpsc::SyncSender<()>, proceed: mpsc::Receiver<()>) {
        AFTER_REWRITE.with(|slot| *slot.borrow_mut() = Some(Hook { entered, proceed }));
    }

    pub(in crate::dispatch) fn install_lock_signals(
        before: mpsc::SyncSender<()>,
        after: mpsc::SyncSender<()>,
    ) {
        BEFORE_LOCK.with(|slot| *slot.borrow_mut() = Some(before));
        AFTER_LOCK.with(|slot| *slot.borrow_mut() = Some(after));
    }

    pub(in crate::dispatch) fn signal_before_lock() {
        if let Some(tx) = BEFORE_LOCK.with(|slot| slot.borrow_mut().take()) {
            let _ = tx.send(());
        }
    }

    pub(in crate::dispatch) fn signal_after_lock() {
        if let Some(tx) = AFTER_LOCK.with(|slot| slot.borrow_mut().take()) {
            let _ = tx.send(());
        }
    }

    pub(in crate::dispatch) fn notify_after_rewrite() {
        AFTER_REWRITE.with(|slot| {
            if let Some(hook) = slot.borrow_mut().take() {
                let _ = hook.entered.send(());
                let _ = hook.proceed.recv();
            }
        });
    }
}

#[cfg(test)]
#[path = "fs/tests.rs"]
mod tests;

#[cfg(test)]
#[path = "fs/rw_close_budget_tests.rs"]
mod rw_close_budget_tests;

/// The host end of one bare fd 1/2 write: the carrier's inherited host fd or
/// the embedder's writer. A captured route has none; it appends in place.
pub(in crate::dispatch) enum HostStdioSink {
    /// The carrier's own host fd 1 or 2, with the run's stream locks.
    Inherit(i32, InheritedWriters),
    /// The embedder's writer for the stream.
    Piped(SharedWriter),
}

impl HostStdioSink {
    /// The host sink `route` names for guest `fd`, if the write leaves memory.
    pub(in crate::dispatch) fn of(route: &StdioRoute, fd: i32) -> Option<Self> {
        match (route, fd) {
            (StdioRoute::Inherit(writers), 1 | 2) => Some(Self::Inherit(fd, Arc::clone(writers))),
            (StdioRoute::Piped { stdout, .. }, 1) => Some(Self::Piped(Arc::clone(stdout))),
            (StdioRoute::Piped { stderr, .. }, 2) => Some(Self::Piped(Arc::clone(stderr))),
            _ => None,
        }
    }

    /// Run the host write. The writer's own lock is the only one it takes.
    fn write(&self, bytes: &[u8]) -> DispatchOutcome {
        match self {
            // BLOCKING-IO-OK: the inherited stdout/stderr (the user's
            // tty/pipe); blocking here is the correct backpressure.
            // The stream's own lock keeps one guest write contiguous on the
            // inherited fd, as a Linux tty write is; no carrier guard is held.
            Self::Inherit(fd, writers) => {
                let _stream = writers.lock_stream(*fd);
                FsView::write_all_stdio(*fd, bytes)
            }
            // BLOCKING-IO-OK: the embedder's writer runs on this vCPU thread;
            // a blocking writer blocks this guest write, like a full pipe.
            Self::Piped(writer) => match writer.write_all(bytes) {
                Ok(()) => DispatchOutcome::returned_len_or_errno(bytes.len()),
                Err(error) => DispatchOutcome::errno(crate::host_to_linux_errno(
                    error.raw_os_error().unwrap_or(libc::EIO),
                )),
            },
        }
    }
}

/// One bare fd 1/2 write bound to its exact host sink and owning its bytes.
///
/// The dispatcher prepares it while the carrier holds its dispatcher and
/// stopped-CPU custody guards; the carrier runs it only after releasing both,
/// then reacquires custody for the authenticated completion (#4034). Nothing
/// but the sink's own writer lock is held while it runs, so another CPU's
/// forward makes progress while this one blocks in a slow writer.
#[must_use = "a prepared stdio write must reach its sink"]
pub struct StdioSinkWork {
    sink: HostStdioSink,
    bytes: Vec<u8>,
}

impl StdioSinkWork {
    /// The number of bytes this write owes its sink.
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Prepared work always carries at least one byte.
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Write every byte to the sink; the guest return value of the write.
    /// Call with no dispatcher or custody guard held.
    pub fn run(self) -> i64 {
        stdio_retval(self.sink.write(&self.bytes))
    }

    /// Settle a native host-file `Write` record whose reply was written under
    /// the dispatcher as this write's full length: check that reply first,
    /// then run the sink and amend the reply to the sink's own result (a
    /// short count or an errno). A record that does not carry exactly that
    /// reply is refused before any byte reaches the sink.
    /// Call with no dispatcher or custody guard held (#4034).
    pub fn settle_host_file_reply(
        self,
        record: &mut [u8],
    ) -> Result<(), carrick_core_abi::host_file::HostFileRecordError> {
        let expected = i64::try_from(self.bytes.len())
            .map_err(|_| carrick_core_abi::host_file::HostFileRecordError::Invalid)?;
        match carrick_core_abi::host_file::reply(record) {
            Some(reply) if reply.result == expected && reply.output.is_empty() => {}
            _ => return Err(carrick_core_abi::host_file::HostFileRecordError::Invalid),
        }
        let result = self.run();
        if result == expected {
            return Ok(());
        }
        carrick_core_abi::host_file::settle_written_count(record, expected, result)
    }
}

impl core::fmt::Debug for StdioSinkWork {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let sink = match self.sink {
            HostStdioSink::Inherit(fd, _) => fd,
            HostStdioSink::Piped(_) => -1,
        };
        f.debug_struct("StdioSinkWork")
            .field("inherit_fd", &sink)
            .field("len", &self.bytes.len())
            .finish()
    }
}

/// The guest return value of a settled stdio write.
pub(in crate::dispatch) fn stdio_retval(outcome: DispatchOutcome) -> i64 {
    match outcome {
        DispatchOutcome::Returned { value } => value,
        DispatchOutcome::Errno { errno } => errno.guest_retval(),
        _ => carrick_abi::LINUX_EIO.guest_retval(),
    }
}

/// A bare fd 1/2 write prepared under the dispatcher.
#[derive(::core::fmt::Debug)]
#[must_use = "a prepared stdio write must reach its sink"]
pub enum PreparedStdio {
    /// The write completed under the dispatcher (a captured route, an empty
    /// write, or a refusal): its outcome.
    Done(DispatchOutcome),
    /// The write owes a host sink; run it outside every carrier guard.
    Sink(StdioSinkWork),
}

impl PreparedStdio {
    /// The sink work, or the guest return value of a write already done.
    pub fn into_sink(self) -> Result<StdioSinkWork, i64> {
        match self {
            Self::Done(outcome) => Err(stdio_retval(outcome)),
            Self::Sink(work) => Ok(work),
        }
    }
}
