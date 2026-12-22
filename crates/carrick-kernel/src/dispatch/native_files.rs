//! Carrier half of the native host-file venue (#894).
//!
//! A ring-owned (native) process has no host task and no host fd table. Its
//! descriptors live in its ring namespace; a host-backed descriptor there is
//! an `IpcBacking::Host` token naming one host resource. When the ring stages
//! a [`carrick_core_abi::host_file`] record, the carrier pins the exact
//! description the caller's table names, serves the operation on its host
//! resource through the same code the dispatcher uses for that resource, and
//! writes the reply in place. Nothing here owns a descriptor number.
//!
//! Writes also serve inherited host-file descriptions through their pinned
//! physical backing, including a parent's redirected stdout after host close.
//! Resources outside the venue's operation set remain counted ENOSYS.
use std::sync::Arc;

use carrick_abi::{LINUX_AT_FDCWD, LinuxOpenFlags};
use carrick_core_abi::host_file::{AccessContext, HostFileHeader, HostFileOp, HostFileRequestView};
use carrick_el1_abi::ipc::fd;
use zerocopy::{FromBytes, IntoBytes};

use super::resources::NativeFsAuthority;
use super::{DispatchOutcome, SyscallDispatcher};
use crate::el1_ipc::{HostIpc, HostResource, InstallHostDescriptionError, PinnedHostResourceError};
use crate::kernel::objects::ImplicitHostStdio;

/// Extract the backing `(st_dev, st_ino)` identity of a host-file description
/// for `MAP_SHARED` futex object keying (#4275).
pub(crate) fn host_file_object_identity(
    description: &crate::kernel::FileDescription,
) -> Option<carrick_core_abi::HostFileObjectIdentity> {
    description
        .inspect_kind(|open| match open {
            crate::dispatch::OpenDescription::HostFile { host_fd, .. } => {
                carrick_vfs::host_size::identity(std::os::fd::AsFd::as_fd(host_fd)).and_then(|id| {
                    carrick_core_abi::HostFileObjectIdentity::from_raw(id.dev, id.ino)
                })
            }
            _ => None,
        })
        .flatten()
}

const _: () = assert!(
    core::mem::size_of::<carrick_abi::LinuxStat>()
        == carrick_personality_linux::native_host_file::LINUX_STAT_BYTES
);
const _: () = assert!(
    core::mem::size_of::<carrick_abi::LinuxStatx>()
        == carrick_personality_linux::native_host_file::LINUX_STATX_BYTES
);

const _: () = assert!(
    core::mem::size_of::<carrick_abi::LinuxStatfs>() == carrick_core_abi::host_file::STATFS_BYTES
);

/// The carrier refused a staged record; the ring answers counted ENOSYS.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativeHostFileRefusal;

/// A served record. A private-mapping record also hands the carrier the
/// retained byte source, which it must register for the caller's MM before
/// acknowledging (the reply names it).
#[derive(Default)]
pub struct NativeHostFileServed {
    pub retained_source: Option<Arc<dyn carrick_hal::fork_stock::HostBackingRetention>>,
    /// The request would block on a host object (#231): no reply was
    /// written, and the transport answers the requesting member an owner
    /// wait on its host-readiness queue from this sampled revision
    /// ([`carrick_core_abi::PortalWaitCause::HostReadiness`]).
    pub host_ready_wait: Option<u64>,
}

impl NativeHostFileServed {
    /// The transport's answer for this served record.
    pub fn into_reply(self) -> carrick_hal::fork_stock::NativeHostFileReply {
        match self.host_ready_wait {
            Some(revision) => {
                carrick_hal::fork_stock::NativeHostFileReply::HostReadyWait { revision }
            }
            None => carrick_hal::fork_stock::NativeHostFileReply::Replied(self.retained_source),
        }
    }
}

fn native_descriptor_exec_source_in(
    owner: &Arc<HostIpc>,
    table: [u64; 3],
    fd: i32,
) -> Result<super::executable_authority::ExecSource, carrick_abi::LinuxErrno> {
    if fd < 0 {
        return Err(carrick_abi::LINUX_EBADF);
    }
    let table = fd::TableId::from_raw(fd::RawTableId {
        authority: table[0],
        index: table[1],
        generation: table[2],
    });
    let source = owner.with_pinned_host_resource(table, fd::Fd(fd), |resource| {
        let file = resource.downcast_ref::<NativeOpenFile>()?;
        Some(match file.description.retained_exec_source() {
            Some(source) => Ok(source),
            None => super::executable_authority::ExecSource::from_open_description(Arc::clone(
                &file.description,
            ))
            .map_err(|error| match error.raw_os_error() {
                Some(libc::EBADF) => carrick_abi::LINUX_EBADF,
                Some(libc::EACCES) => carrick_abi::LINUX_EACCES,
                _ => carrick_abi::LINUX_EIO,
            }),
        })
    });
    match source {
        Ok(Some(source)) => source,
        Ok(None) => Err(carrick_abi::LINUX_ENOSYS),
        Err(PinnedHostResourceError::BadFd) => Err(carrick_abi::LINUX_EBADF),
        Err(PinnedHostResourceError::InZone | PinnedHostResourceError::Unavailable) => {
            Err(carrick_abi::LINUX_ENOSYS)
        }
    }
}

/// A host description the venue opened for a native process: the host
/// resource behind its `IpcBacking::Host` token, dropped when the ring
/// releases the last descriptor naming it.
pub struct NativeOpenFile {
    description: Arc<crate::kernel::FileDescription>,
}

impl NativeOpenFile {
    /// The host description this native descriptor names.
    pub(in crate::dispatch) fn description(&self) -> &Arc<crate::kernel::FileDescription> {
        &self.description
    }

    /// The native descriptor is a functional reference to the description,
    /// exactly as a host fd slot is: close effects and mapping rules follow.
    fn new(description: Arc<crate::kernel::FileDescription>) -> Self {
        description.retain_fd_ref();
        Self { description }
    }
}

/// Whether a native descriptor's host resource, other than a native network
/// socket, is a socket (#2414). `Some(false)` only for a proven non-socket:
/// a venue-opened file, an inherited file, or a stdio stream (whose `fstat`
/// is the dispatcher's synthetic stdio record). `Some(true)` for a socket
/// the run root created and a child inherited (a physical hold of the
/// root's description, whose `fstat` answers S_IFSOCK); `None` when the
/// resource cannot be inspected.
pub(in crate::dispatch) fn native_resource_is_socket(resource: &HostResource) -> Option<bool> {
    use super::fd_table::OpenDescription;
    let is_socket = |description: &crate::kernel::FileDescription| {
        description.inspect_kind(|open| {
            matches!(
                open,
                OpenDescription::HostSocket { .. }
                    | OpenDescription::InMemorySocket { .. }
                    | OpenDescription::Netlink { .. }
                    | OpenDescription::Packet { .. }
            )
        })
    };
    if resource.downcast_ref::<ImplicitHostStdio>().is_some() {
        return Some(false);
    }
    if let Some(file) = resource.downcast_ref::<NativeOpenFile>() {
        return is_socket(&file.description);
    }
    let hold = resource.downcast_ref::<crate::kernel::objects::IpcPhysicalHold>()?;
    is_socket(hold.retain_io()?.description())
}

impl Drop for NativeOpenFile {
    fn drop(&mut self) {
        // The ring released the last descriptor naming this description.
        self.description.release_fd_ref();
    }
}

/// Where one venue `openat` installs its descriptor: the lowest free number
/// of the caller's own ring table, and nowhere else. The open itself is the
/// dispatcher's one implementation ([`super::fs::OpenSink::Native`]).
pub(in crate::dispatch) struct NativeOpenSink {
    pub(in crate::dispatch) owner: Arc<HostIpc>,
    table: fd::TableId,
    flags: u64,
    pub(in crate::dispatch) waiter: Option<carrick_el1_abi::RecordRef>,
    refused: bool,
}

impl NativeOpenSink {
    /// The open needs a host task this caller does not have: the ring
    /// answers a counted ENOSYS, never a guessed errno.
    pub(in crate::dispatch) fn refuse(&mut self) -> DispatchOutcome {
        self.refused = true;
        DispatchOutcome::errno(carrick_abi::LINUX_ENOSYS)
    }

    pub(in crate::dispatch) fn install(
        &mut self,
        fs: &super::FsView<'_>,
        file: crate::dispatch::fd_table::OpenFile,
    ) -> Result<fd::Fd, carrick_abi::LinuxErrno> {
        let open_flags = LinuxOpenFlags::from_bits_retain(self.flags);
        // The file's identity as the guest's stat names it (#231): the ring
        // keys fcntl(2) and flock(2) locks on it, so two descriptions of one
        // file conflict. An O_PATH description locks nothing.
        let record = if open_flags.contains(LinuxOpenFlags::PATH) {
            None
        } else {
            fs.description_stat_record(&file.description, None).ok()
        };
        // A mount-served open meets O_DIRECTORY only after the host task's
        // install, which then withdraws its fd. A ring descriptor, visible to
        // the caller's other threads at once, is checked before it exists.
        if open_flags.contains(LinuxOpenFlags::DIRECTORY) {
            let mode = match &record {
                Some(record) => record.mode,
                None => fs.description_stat_record(&file.description, None)?.mode,
            };
            if mode & carrick_abi::LINUX_S_IFMT != carrick_abi::LINUX_S_IFDIR {
                return Err(carrick_abi::LINUX_ENOTDIR);
            }
        }
        let identity = record.and_then(|record| {
            Some(fd::record_lock::FileIdentity {
                device: fd::record_lock::FileDevice::new(record.fs_identity as u32),
                inode: fd::record_lock::FileInode::new(record.ino)?,
            })
        });
        let access = if open_flags.contains(LinuxOpenFlags::PATH) {
            fd::AccessMode::Path
        } else {
            match self.flags & carrick_abi::LINUX_O_ACCMODE {
                carrick_abi::LINUX_O_RDONLY => fd::AccessMode::ReadOnly,
                carrick_abi::LINUX_O_WRONLY => fd::AccessMode::WriteOnly,
                // The open validated the access mode first (EINVAL).
                _ => fd::AccessMode::ReadWrite,
            }
        };
        let status = super::fs::reportable_status_flags(file.description.common().status_flags());
        let status = fd::StatusFlags {
            append: open_flags.contains(LinuxOpenFlags::APPEND),
            nonblock: open_flags.contains(LinuxOpenFlags::NONBLOCK),
            asynchronous: false,
            direct: false,
            noatime: false,
            dsync: false,
            sync: false,
            immutable: status
                & !(carrick_abi::LINUX_O_ACCMODE
                    | carrick_abi::LINUX_O_NONBLOCK
                    | carrick_abi::LINUX_O_APPEND
                    | LinuxOpenFlags::ASYNC.bits()),
        };
        match self.owner.install_host_description(
            self.table,
            Box::new(NativeOpenFile::new(Arc::clone(&file.description))),
            access,
            status,
            identity,
            open_flags.contains(LinuxOpenFlags::CLOEXEC),
        ) {
            Ok(number) => Ok(number),
            Err(InstallHostDescriptionError::TooManyFiles) => Err(carrick_abi::LINUX_EMFILE),
            Err(InstallHostDescriptionError::FileTableFull) => Err(carrick_abi::LINUX_ENFILE),
            Err(InstallHostDescriptionError::NoMemory) => Err(carrick_abi::LINUX_ENOMEM),
            Err(InstallHostDescriptionError::Unavailable) => {
                self.refused = true;
                Err(carrick_abi::LINUX_ENOSYS)
            }
        }
    }
}

/// A native poll's answer: served now, or a host-readiness wait.
enum NativePoll {
    Served(Served),
    Wait(u64),
}

/// Which mapping a native map request retains a source for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum NativeMapRoute {
    /// [`HostFileOp::MapPrivate`]: bytes copied on first touch.
    Private,
    /// [`HostFileOp::MapShared`]: the carrier maps the host file's own
    /// pages, so only a host file opened read-write is served.
    Window,
}

enum Served {
    Reply(i64, Vec<u8>),
    Source(
        Arc<dyn carrick_hal::fork_stock::HostBackingRetention>,
        carrick_core_abi::host_file::MapSourceObjectReply,
    ),
    /// The call would block on a host descriptor (e.g. implicit host stdin):
    /// enrolled in the shared `HostReadinessReactor`, awaiting notification
    /// past this sampled host-readiness queue revision.
    HostReadyWait(u64),
    Refused,
}

impl Served {
    fn errno(errno: carrick_abi::LinuxErrno) -> Self {
        Self::Reply(errno.guest_retval(), Vec::new())
    }
    fn value(value: i64) -> Self {
        Self::Reply(value, Vec::new())
    }
}

/// The standard stream a host-duplicated stdio description names, if any.
fn duplicated_stdio_stream(description: &crate::kernel::FileDescription) -> Option<i32> {
    description
        .inspect_kind(|open| match open {
            super::OpenDescription::HostPipe { stdio_stream, .. } => *stdio_stream,
            _ => None,
        })
        .flatten()
}

fn outcome_result(outcome: DispatchOutcome) -> i64 {
    match outcome {
        DispatchOutcome::Returned { value } => value,
        DispatchOutcome::Errno { errno } => errno.guest_retval(),
        _ => carrick_abi::LINUX_EIO.guest_retval(),
    }
}

/// A ring task's chdir lookup: a `Newfstatat` whose reply area has room
/// past `struct stat` for a name ([`HostFileOp::Newfstatat`]). It runs the
/// host task's own chdir lookup ([`super::FsView::chdir_target`]: a
/// directory, searchable by the caller) under the caller's access context
/// and replies with the directory's `struct stat` followed by the cwd
/// spelling the ring then stores in the caller's row.
fn native_chdir_lookup(fs: &super::FsView<'_>, path: &str) -> Served {
    let target = match fs.chdir_target(path) {
        Ok(target) => target,
        Err(errno) => return Served::errno(errno),
    };
    let record = match fs.path_stat_record_for(None, LINUX_AT_FDCWD, &target, 0) {
        Ok(record) => record,
        Err(super::DispatchError::Errno(errno)) => return Served::errno(errno),
        // A native caller has no caller-relative synthetic answer to wait on.
        Err(_) => return Served::Refused,
    };
    let mut reply = native_stat_bytes(HostFileOp::Newfstatat, &record);
    reply.extend_from_slice(target.as_bytes());
    Served::Reply(0, reply)
}

impl SyscallDispatcher {
    /// The executable object behind a native process's descriptor `fd`, for
    /// `execveat(fd, "", AT_EMPTY_PATH)` (`fexecve`, #1530). The descriptor
    /// lives in the caller's ring table (`table`, the raw table id words its
    /// ring owner sealed into the exec request) and is pinned there now, as
    /// Linux resolves it for the in-progress call.
    ///
    /// Linux executes the open file, never its name, so this retains the
    /// description's own object exactly as the host lane's `/proc/self/fd/N`
    /// exec does (`HostExecFdSources`): its retained exec source, or the
    /// opened file itself (a duplicated host descriptor, or a memory file's
    /// shared bytes). A rename or replacement of the path after the open
    /// cannot change what runs.
    ///
    /// Served exactly or left unrouted: a closed descriptor is EBADF; an
    /// opened object that is not a regular file is EACCES, as Linux; an
    /// in-zone object or implicit stdio is ENOSYS.
    pub fn native_descriptor_exec_source(
        &self,
        table: [u64; 3],
        fd: i32,
    ) -> Result<super::executable_authority::ExecSource, carrick_abi::LinuxErrno> {
        let owner = self
            .kernel_binding
            .read()
            .kernel()
            .existing_ipc()
            .ok_or(carrick_abi::LINUX_ENOSYS)?;
        native_descriptor_exec_source_in(&owner, table, fd)
    }

    /// Serve one ring-staged host-file record in place for a native process
    /// of this run. A descriptor is resolved and pinned in the caller's own
    /// ring table now, as Linux resolves it for an in-progress call. A path
    /// resolves under the caller's own access context, which the ring task
    /// row owns and the record carries by value (credentials, umask, cwd and
    /// root); no host task, fd table, credential or cwd of this dispatcher's
    /// task is consulted, and nothing outlives the call.
    pub fn serve_native_host_file(
        &self,
        record: &mut [u8],
        executable: Option<Arc<dyn carrick_hal::fork_stock::ExecutableIdentity>>,
    ) -> Result<NativeHostFileServed, NativeHostFileRefusal> {
        let Some(owner) = self.kernel_binding.read().kernel().existing_ipc() else {
            return Err(NativeHostFileRefusal);
        };
        self.serve_native_host_file_in(&owner, record, executable)
    }

    /// [`Self::serve_native_host_file`] for an authenticated requesting
    /// member, `waiter`: a host network call that would block answers an
    /// owner wait on its host-readiness queue
    /// ([`NativeHostFileServed::host_ready_wait`]) instead of a refusal.
    pub fn serve_native_host_file_for(
        &self,
        record: &mut [u8],
        executable: Option<Arc<dyn carrick_hal::fork_stock::ExecutableIdentity>>,
        waiter: carrick_el1_abi::RecordRef,
    ) -> Result<NativeHostFileServed, NativeHostFileRefusal> {
        let Some(owner) = self.kernel_binding.read().kernel().existing_ipc() else {
            return Err(NativeHostFileRefusal);
        };
        self.serve_native_host_file_with_authority(&owner, record, None, executable, Some(waiter))
    }

    /// Serve a request whose authenticated member retains host-root resources.
    /// Descriptor allocation still belongs exclusively to the ring namespace.
    /// Record `fd` in the host size door and recall any in-zone delegation once
    /// the carrier's `WindowSlotBudget` admits a shared file window (#1338 A1).
    /// Returns a reference-counted pin that removes the fence entry when the
    /// last carrier holding a slot drops it (#2975 P0 2).
    pub fn admit_window_inode(
        &self,
        fd: std::os::fd::BorrowedFd<'_>,
    ) -> Option<std::sync::Arc<dyn std::any::Any + Send + Sync>> {
        let registration = carrick_vfs::host_size::record(fd)?;
        crate::el1_delegation::recall_inode(registration.identity());
        Some(std::sync::Arc::new(registration))
    }

    pub fn serve_host_root_file(
        &self,
        resources: &super::resources::HostRootResources,
        record: &mut [u8],
        waiter: Option<carrick_el1_abi::RecordRef>,
    ) -> Result<NativeHostFileServed, NativeHostFileRefusal> {
        let owner = self
            .kernel_binding
            .read()
            .kernel()
            .existing_ipc()
            .ok_or(NativeHostFileRefusal)?;
        let resources = resources.snapshot().map_err(|_| NativeHostFileRefusal)?;
        // The root's ring stages its writes unstamped: its limits stay in
        // this custody, so the carrier stamps the root's own soft
        // `RLIMIT_FSIZE`, read now as Linux reads it at each write.
        carrick_personality_linux::native_host_file::stamp_write_file_size_limit(record, || {
            Ok::<_, core::convert::Infallible>(
                resources
                    .rlimits()
                    .get(carrick_abi::LinuxResource::Fsize)
                    .rlim_cur,
            )
        })
        .unwrap_or_else(|never| match never {});
        let executable = carrick_core_abi::host_file::request_parts(record)
            .filter(|(header, _, _)| header.op == HostFileOp::Readlinkat)
            .and_then(|_| self.root_executable_seed());
        self.serve_native_host_file_with_authority(
            &owner,
            record,
            Some(&resources),
            executable,
            waiter,
        )
    }

    /// The transient filesystem authority of one path crossing, built from
    /// the caller's access context. Fresh credential and fs-context objects:
    /// they share nothing with any host task and drop with the call.
    fn native_access_authority(&self, context: &AccessContext<'_>) -> Option<NativeFsAuthority> {
        let cwd = std::str::from_utf8(context.cwd).ok()?.to_owned();
        let root = match context.root {
            Some(root) => Some(std::str::from_utf8(root).ok()?.to_owned()),
            None => None,
        };
        let binding = self.kernel_binding.read();
        let ids = binding.kernel().object_ids();
        let id = context.ids;
        let mut credentials =
            crate::kernel::Credentials::from_values(crate::kernel::CredentialsValues {
                id: ids.credentials_id().ok()?,
                ruid: carrick_abi::NsUid::new(id.ruid),
                euid: carrick_abi::NsUid::new(id.euid),
                suid: carrick_abi::NsUid::new(id.suid),
                rgid: carrick_abi::NsGid::new(id.rgid),
                egid: carrick_abi::NsGid::new(id.egid),
                sgid: carrick_abi::NsGid::new(id.sgid),
                fsuid: carrick_abi::NsUid::new(id.fsuid),
                fsgid: carrick_abi::NsGid::new(id.fsgid),
                umask: context.umask & 0o777,
            });
        // Without `setgroups` the caller has the launch identity's groups,
        // which the host derives from `/etc/group` exactly as for the root
        // task. An installed list, even an empty one, is the complete set.
        if let Some(groups) = context.groups() {
            credentials.set_supplementary_groups(groups.map(carrick_abi::NsGid::new).collect());
        }
        let fs_context = crate::kernel::FsContext::new(ids.fs_context_id().ok()?);
        fs_context.set_cwd(cwd);
        fs_context.set_chroot_root(root);
        Some(NativeFsAuthority::new(
            Arc::new(credentials),
            Arc::new(fs_context),
        ))
    }

    fn serve_native_host_file_in(
        &self,
        owner: &Arc<HostIpc>,
        record: &mut [u8],
        executable: Option<Arc<dyn carrick_hal::fork_stock::ExecutableIdentity>>,
    ) -> Result<NativeHostFileServed, NativeHostFileRefusal> {
        self.serve_native_host_file_with_authority(owner, record, None, executable, None)
    }

    fn serve_native_host_file_with_authority(
        &self,
        owner: &Arc<HostIpc>,
        record: &mut [u8],
        host_root: Option<&super::resources::HostRootResourceSnapshot>,
        executable: Option<Arc<dyn carrick_hal::fork_stock::ExecutableIdentity>>,
        waiter: Option<carrick_el1_abi::RecordRef>,
    ) -> Result<NativeHostFileServed, NativeHostFileRefusal> {
        let view = HostFileRequestView::parse(record).map_err(|_| NativeHostFileRefusal)?;
        let header = view.header();
        let table = fd::TableId::from_raw(fd::RawTableId {
            authority: header.table[0],
            index: header.table[1],
            generation: header.table[2],
        });
        let served = if header.op.resolves_path() {
            // Every path record leads with its caller's access context.
            let (mut authority, path) = if let Some(root) = host_root {
                (root.filesystem().clone(), view.input())
            } else {
                let (context, path) =
                    AccessContext::decode(view.input()).ok_or(NativeHostFileRefusal)?;
                if header.op == HostFileOp::Readlinkat
                    && context.root.is_some_and(|root| root != b"/")
                {
                    return Err(NativeHostFileRefusal);
                }
                (
                    self.native_access_authority(&context)
                        .ok_or(NativeHostFileRefusal)?,
                    path,
                )
            };
            if header.op == HostFileOp::Readlinkat {
                authority.executable = executable;
            }
            if matches!(
                header.op,
                HostFileOp::GetXattr | HostFileOp::ListXattr | HostFileOp::SetXattr
            ) {
                super::resources::with_native_fs_scope(&authority, || {
                    self.serve_native_xattr(owner, table, header, path, view.output_capacity())
                })
                .ok_or(NativeHostFileRefusal)?
            } else {
                // Carrick's VFS names paths as UTF-8; any other byte string is
                // not served rather than altered.
                let path = std::str::from_utf8(path).map_err(|_| NativeHostFileRefusal)?;
                // The VFS's reversible path form, as the dispatcher reads a
                // guest path (`read_guest_c_string`): a guest's own scalar in
                // the codec's escape window is itself escaped, so it names
                // its own entry and can never spell a Carrick-internal one
                // (#3615's copy-up work directory).
                let escaped;
                let path = if carrick_vfs::pathcodec::has_escaped_bytes(path) {
                    escaped = carrick_vfs::pathcodec::encode_bytes(path.as_bytes());
                    escaped.as_str()
                } else {
                    path
                };
                let capacity = view.output_capacity();
                if matches!(
                    header.op,
                    HostFileOp::Fchdir | HostFileOp::Fchmod | HostFileOp::Fchown
                ) {
                    // A descriptor call with the caller's authority: no path.
                    if !path.is_empty() {
                        return Err(NativeHostFileRefusal);
                    }
                    super::resources::with_native_fs_scope(&authority, || {
                        if header.op == HostFileOp::Fchdir {
                            self.serve_native_fchdir(owner, table, header)
                        } else {
                            self.serve_native_descriptor_attr(owner, table, header)
                        }
                    })
                    .ok_or(NativeHostFileRefusal)?
                } else if path.is_empty() {
                    // The descriptor form of a path call (`statx(fd, "",
                    // AT_EMPTY_PATH)`): it names the caller's descriptor, which
                    // lives in its ring table, never a host fd table (#1503).
                    self.serve_native_empty_path(owner, table, header, capacity)
                } else {
                    super::resources::with_native_fs_scope(&authority, || {
                        self.serve_native_path_request(owner, table, header, path, capacity, waiter)
                    })
                    .ok_or(NativeHostFileRefusal)?
                }
            }
        } else if header.op == HostFileOp::MapShared
            && header.flags == carrick_core_abi::host_file::MAP_SHARED_ANONYMOUS
        {
            // `MAP_SHARED|MAP_ANONYMOUS` names no descriptor: it never
            // reaches the caller's table (#3176).
            if header.fd != -1 || header.args[0] != 0 {
                return Err(NativeHostFileRefusal);
            }
            self.native_map_shared_anonymous(header.args[1])
        } else if header.op == HostFileOp::Ioctl {
            self.serve_native_ioctl(owner, table, header, view.input(), view.output_capacity())
        } else if header.op == HostFileOp::Poll {
            match self.serve_native_poll(
                owner,
                table,
                header,
                view.input(),
                view.output_capacity(),
                waiter,
            ) {
                NativePoll::Served(served) => served,
                NativePoll::Wait(revision) => {
                    return Ok(NativeHostFileServed {
                        retained_source: None,
                        host_ready_wait: Some(revision),
                    });
                }
            }
        } else if header.op == HostFileOp::EpollSocketCtl {
            match self.serve_native_epoll_ctl(owner, table, header) {
                Ok(()) => Served::Reply(0, Vec::new()),
                Err(errno) => Served::errno(errno),
            }
        } else if header.op == HostFileOp::ReadinessSetCtl {
            match self.serve_native_readiness_set_ctl(owner, header, view.input()) {
                super::net::native_epoll::SetCtl::Registered => Served::Reply(0, Vec::new()),
                super::net::native_epoll::SetCtl::Errno(errno) => Served::errno(errno),
                super::net::native_epoll::SetCtl::Unserved => Served::Refused,
            }
        } else if header.op == HostFileOp::NetSyscall {
            match self.serve_native_net_call(owner, table, header, view.input(), waiter) {
                super::net::native::NetServed::Reply(result, output) => {
                    Served::Reply(result, output)
                }
                super::net::native::NetServed::Wait { revision, timed } => {
                    if timed && !view.mark_timed_wait() {
                        return Err(NativeHostFileRefusal);
                    }
                    return Ok(NativeHostFileServed {
                        retained_source: None,
                        host_ready_wait: Some(revision),
                    });
                }
                super::net::native::NetServed::Refused => Served::Refused,
            }
        } else if let Some(served) =
            self.serve_native_socket_record(owner, table, header, &view, waiter)
        {
            match served {
                super::net::native::NetServed::Reply(result, output) => {
                    Served::Reply(result, output)
                }
                super::net::native::NetServed::Wait { revision, timed } => {
                    if timed && !view.mark_timed_wait() {
                        return Err(NativeHostFileRefusal);
                    }
                    return Ok(NativeHostFileServed {
                        retained_source: None,
                        host_ready_wait: Some(revision),
                    });
                }
                super::net::native::NetServed::Refused => Served::Refused,
            }
        } else {
            match owner.with_pinned_host_description(table, fd::Fd(header.fd), |resource, flags| {
                match host_root.and_then(|root| self.host_root_projection(root, header, resource)) {
                    Some(description) => self.serve_native_open_file(
                        header,
                        &description,
                        view.input(),
                        view.output_capacity(),
                    ),
                    None => self.serve_native_resource(
                        owner,
                        header,
                        resource,
                        flags.nonblock,
                        view.input(),
                        view.output_capacity(),
                        waiter,
                    ),
                }
            }) {
                Ok(served) => served,
                // Closed after the ring staged the call: the descriptor is gone.
                Err(PinnedHostResourceError::BadFd) => Served::errno(carrick_abi::LINUX_EBADF),
                // Replaced by an in-zone object, or contended: never guess.
                Err(PinnedHostResourceError::InZone | PinnedHostResourceError::Unavailable) => {
                    Served::Refused
                }
            }
        };
        let (result, output, retained_source) = match served {
            Served::Reply(result, output) => (result, output, None),
            Served::Source(source, reply) => (0, reply.encode().to_vec(), Some(source)),
            Served::HostReadyWait(revision) => {
                return Ok(NativeHostFileServed {
                    retained_source: None,
                    host_ready_wait: Some(revision),
                });
            }
            Served::Refused => return Err(NativeHostFileRefusal),
        };
        view.reply(result, &output)
            .map_err(|_| NativeHostFileRefusal)?;
        Ok(NativeHostFileServed {
            retained_source,
            host_ready_wait: None,
        })
    }

    /// A `read`, `write` or `fstat` record whose descriptor is a native host
    /// network socket: the socket's own call (#231). `None` for any other
    /// record or descriptor, which keeps its file route.
    fn serve_native_socket_record(
        &self,
        owner: &Arc<HostIpc>,
        table: fd::TableId,
        header: HostFileHeader,
        view: &HostFileRequestView<'_>,
        waiter: Option<carrick_el1_abi::RecordRef>,
    ) -> Option<super::net::native::NetServed> {
        if !matches!(
            header.op,
            HostFileOp::Read | HostFileOp::Write | HostFileOp::Fstat
        ) {
            return None;
        }
        owner
            .with_pinned_host_description(table, fd::Fd(header.fd), |resource, flags| {
                let socket = resource.downcast_ref::<super::net::native::NativeNetFile>()?;
                self.serve_native_socket_file_op(
                    owner,
                    table,
                    header,
                    socket,
                    flags.nonblock,
                    view.input(),
                    view.output_capacity(),
                    waiter,
                )
            })
            .ok()
            .flatten()
    }

    /// The run root's own host-table description behind a projected ring
    /// descriptor, for the calls that carry its offset or contents. A
    /// descriptor the root's host table opened (one it inherited at launch)
    /// is published in its ring namespace as a physical hold whose own
    /// description has a separate cursor; the host table's description is
    /// the one owner Linux shares between every descriptor of the file
    /// (#1714). Authenticated by physical identity: a different file at the
    /// same number is not served. Only a regular file or directory: the
    /// carrier never waits on a pipe, terminal or socket.
    fn host_root_projection(
        &self,
        root: &super::resources::HostRootResourceSnapshot,
        header: HostFileHeader,
        resource: &HostResource,
    ) -> Option<Arc<crate::kernel::FileDescription>> {
        if !matches!(
            header.op,
            HostFileOp::Read | HostFileOp::Pread | HostFileOp::Lseek | HostFileOp::Getdents64
        ) {
            return None;
        }
        let hold = resource.downcast_ref::<crate::kernel::objects::IpcPhysicalHold>()?;
        let description = root.host_description(header.fd)?;
        let file = description
            .inspect_kind(|open| {
                matches!(
                    open,
                    super::OpenDescription::File { .. }
                        | super::OpenDescription::HostFile { .. }
                        | super::OpenDescription::InMemoryFile { .. }
                        | super::OpenDescription::Directory { .. }
                )
            })
            .unwrap_or(false);
        (file && hold.projects(&description)).then_some(description)
    }

    /// A path call with an empty path. Only `statx(fd, "", AT_EMPTY_PATH)`
    /// is staged this way (the ring stages `newfstatat`'s descriptor form as
    /// [`HostFileOp::Fstat`], and an `AT_FDCWD` base as `"."`): it is the
    /// pinned descriptor's own stat, exactly as `fstat`. Any other empty
    /// path is refused (counted ENOSYS) rather than resolved: the dispatcher's
    /// empty-path lookup reads a host fd table a native process does not have.
    fn serve_native_empty_path(
        &self,
        owner: &Arc<HostIpc>,
        table: fd::TableId,
        header: HostFileHeader,
        capacity: usize,
    ) -> Served {
        let flags = u64::from(header.flags);
        if header.op == HostFileOp::Readlinkat && header.fd == LINUX_AT_FDCWD as i32 {
            return Served::errno(carrick_abi::LINUX_ENOENT);
        }
        if header.op != HostFileOp::Statx
            || flags & carrick_abi::LINUX_AT_EMPTY_PATH == 0
            || header.fd < 0
        {
            return Served::Refused;
        }
        if !super::format_stat::linux_statx_flags_are_supported(flags)
            || header.args[0] & carrick_abi::LINUX_STATX_RESERVED != 0
        {
            return Served::errno(carrick_abi::LINUX_EINVAL);
        }
        match owner.with_pinned_host_resource(table, fd::Fd(header.fd), |resource| {
            self.serve_native_resource(owner, header, resource, false, &[], capacity, None)
        }) {
            Ok(served) => served,
            Err(PinnedHostResourceError::BadFd) => Served::errno(carrick_abi::LINUX_EBADF),
            Err(PinnedHostResourceError::InZone | PinnedHostResourceError::Unavailable) => {
                Served::Refused
            }
        }
    }

    /// A readiness snapshot of a native `ppoll` set ([`HostFileOp::Poll`]).
    /// Each live entry is pinned in the caller's table now, as Linux resolves
    /// each descriptor during the scan, and observed through the same
    /// readiness the dispatcher reports for that resource to a host-served
    /// task (implicit stdio streams, venue-opened descriptions and host
    /// network sockets). An absent descriptor is `POLLNVAL`. An in-zone
    /// member, a contended table or a resource this venue does not observe
    /// refuses the whole set: a partial answer would misreport its ready
    /// count.
    ///
    /// An empty snapshot for a caller that would wait waits on `waiter`'s
    /// host-readiness queue (#231), sampled before the scan, for the set's
    /// host objects, or until the call's deadline, fixed by its first empty
    /// snapshot; at the deadline the answer is 0, as Linux times out. With
    /// no waiter, or a member the reactor cannot observe, the set is refused,
    /// never answered with a fake timeout.
    ///
    /// Divergence from Linux: a zero-timeout scan that finds nothing ready
    /// while an unblocked signal is pending returns 0 here, where Linux
    /// returns EINTR. The carrier cannot see the caller's pending signals;
    /// the ring delivers the signal on return. #1051 owns poll's signal and
    /// EINTR semantics.
    fn serve_native_poll(
        &self,
        owner: &Arc<HostIpc>,
        table: fd::TableId,
        header: HostFileHeader,
        input: &[u8],
        capacity: usize,
        waiter: Option<carrick_el1_abi::RecordRef>,
    ) -> NativePoll {
        use carrick_core_abi::host_file::{POLLFD_BYTES, PollWait};
        let may_wait = match PollWait::from_raw(header.args[0]) {
            Some(PollWait::Snapshot) => false,
            Some(PollWait::MayWait) => true,
            None => return NativePoll::Served(Served::Refused),
        };
        use carrick_core_abi::host_file::{PollShape, SelectSets};
        let Some(shape) =
            PollShape::from_raw(header.args[carrick_core_abi::host_file::POLL_SHAPE_ARG])
        else {
            return NativePoll::Served(Served::Refused);
        };
        // A select's entries lead its sets, which only its ring reads.
        let input = match shape {
            PollShape::Poll => input,
            PollShape::Select => match SelectSets::split(input) {
                Some((entries, _)) => entries,
                None => return NativePoll::Served(Served::Refused),
            },
        };
        if input.is_empty() || !input.len().is_multiple_of(POLLFD_BYTES) || capacity != input.len()
        {
            return NativePoll::Served(Served::Refused);
        }
        // Sample before the scan: a readiness notification after this point
        // reruns the member's park at once.
        let revision = waiter
            .filter(|_| may_wait)
            .and_then(|record| owner.host_ready_revision(record));
        let mut output = input.to_vec();
        let mut ready = 0i64;
        let mut interests = Vec::new();
        for entry in output.chunks_exact_mut(POLLFD_BYTES) {
            let fd = i32::from_le_bytes([entry[0], entry[1], entry[2], entry[3]]);
            let events = i16::from_le_bytes([entry[4], entry[5]]);
            let revents = if fd < 0 {
                0
            } else {
                match owner.with_pinned_host_resource(table, fd::Fd(fd), |resource| {
                    let revents = self.native_resource_poll_events(resource, events)?;
                    if revents == 0 && revision.is_some() {
                        interests.push(self.native_resource_poll_interest(resource, events)?);
                    }
                    Some(revents)
                }) {
                    Ok(Some(revents)) => match shape {
                        PollShape::Poll => {
                            revents
                                & (events
                                    | carrick_abi::LINUX_POLLERR
                                    | carrick_abi::LINUX_POLLHUP
                                    | carrick_abi::LINUX_POLLNVAL)
                        }
                        PollShape::Select => {
                            carrick_core_abi::host_file::select_ready(events, revents)
                        }
                    },
                    Err(PinnedHostResourceError::BadFd) => match shape {
                        PollShape::Poll => carrick_abi::LINUX_POLLNVAL,
                        // select(2): a descriptor closed since the ring
                        // staged the set is EBADF, and no set is rewritten.
                        PollShape::Select => {
                            if let Some(record) = waiter {
                                owner.poll_deadlines().clear(record);
                            }
                            return NativePoll::Served(Served::errno(carrick_abi::LINUX_EBADF));
                        }
                    },
                    Ok(None)
                    | Err(PinnedHostResourceError::InZone | PinnedHostResourceError::Unavailable) =>
                    {
                        return NativePoll::Served(Served::Refused);
                    }
                }
            };
            entry[6..8].copy_from_slice(&revents.to_le_bytes());
            ready += match shape {
                PollShape::Poll => i64::from(revents != 0),
                // select counts every set bit it reports.
                PollShape::Select => i64::from(revents.count_ones()),
            };
        }
        if ready != 0 || !may_wait {
            if let Some(record) = waiter {
                owner.poll_deadlines().clear(record);
            }
            return NativePoll::Served(Served::Reply(ready, output));
        }
        let (Some(record), Some(revision)) = (waiter, revision) else {
            return NativePoll::Served(Served::Refused);
        };
        let timeout_ms = header.args[1] as i64;
        // The call's own deadline, keyed on its ring serial: the same call's
        // records share it, a new call starts its own (#2414 review P0-2).
        let Some(call) = carrick_core_abi::host_file::HostCallSerial::from_raw(
            header.args[carrick_core_abi::host_file::POLL_CALL_SERIAL_ARG],
        ) else {
            return NativePoll::Served(Served::Refused);
        };
        let deadline = (timeout_ms >= 0).then(|| {
            owner.poll_deadlines().deadline(
                record,
                call,
                std::time::Duration::from_millis(timeout_ms as u64),
            )
        });
        if deadline.is_some_and(|deadline| deadline <= std::time::Instant::now()) {
            // The call's own deadline passed with nothing ready: Linux's
            // timeout, with no revents.
            owner.poll_deadlines().clear(record);
            return NativePoll::Served(Served::Reply(0, output));
        }
        let interests: Vec<_> = interests
            .iter()
            .map(
                |(source, fd, events)| crate::host_readiness::HostReadinessInterest {
                    source: *source,
                    fd: std::os::fd::AsFd::as_fd(fd),
                    events: *events,
                },
            )
            .collect();
        let reactor = Arc::clone(self.kernel_binding.read().kernel().host_readiness());
        if owner.watch_host_ready(&reactor, record, &interests, deadline) {
            NativePoll::Wait(revision)
        } else {
            NativePoll::Served(Served::Refused)
        }
    }

    /// The host descriptor a native poll waits on for one resource it found
    /// not ready: its own duplicate, so the descriptor outlives the pin.
    /// `None` for a resource whose readiness the reactor cannot observe.
    fn native_resource_poll_interest(
        &self,
        resource: &HostResource,
        events: i16,
    ) -> Option<(
        crate::host_readiness::HostReadinessSource,
        std::os::fd::OwnedFd,
        i16,
    )> {
        use std::os::fd::BorrowedFd;
        let socket = resource.downcast_ref::<super::net::native::NativeNetFile>()?;
        let host = super::net::NetView::description_host_fd_for_poll(&socket.description())?;
        // SAFETY: the pinned description retains its host fd for this scan.
        let fd = unsafe { BorrowedFd::borrow_raw(host.get()) }
            .try_clone_to_owned()
            .ok()?;
        Some((socket.source(), fd, super::net::host_poll_interest(events)))
    }

    /// Linux poll readiness of one pinned host resource, or `None` for a
    /// resource this venue does not observe.
    fn native_resource_poll_events(&self, resource: &HostResource, events: i16) -> Option<i16> {
        if let Some(stdio) = resource.downcast_ref::<ImplicitHostStdio>() {
            return Some(self.bare_stdio_poll_ready_events(stdio.fd.0, events));
        }
        if let Some(file) = resource.downcast_ref::<NativeOpenFile>() {
            return Some(self.description_poll_ready_events(&file.description, events));
        }
        if let Some(socket) = resource.downcast_ref::<super::net::native::NativeNetFile>() {
            return Some(self.description_poll_ready_events(&socket.description(), events));
        }
        None
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "native resource dispatch carries host-readiness waiter and open flags"
    )]
    fn serve_native_resource(
        &self,
        owner: &Arc<HostIpc>,
        header: HostFileHeader,
        resource: &HostResource,
        nonblock: bool,
        input: &[u8],
        capacity: usize,
        waiter: Option<carrick_el1_abi::RecordRef>,
    ) -> Served {
        if let Some(stdio) = resource.downcast_ref::<ImplicitHostStdio>() {
            return self
                .serve_native_stdio(owner, header, stdio.fd.0, nonblock, input, capacity, waiter);
        }
        if let Some(file) = resource.downcast_ref::<NativeOpenFile>() {
            return self.serve_native_open_file(header, &file.description, input, capacity);
        }
        if let Some(file) = resource.downcast_ref::<crate::kernel::objects::IpcPhysicalHold>() {
            return match header.op {
                HostFileOp::MapPrivate | HostFileOp::MapShared => match file.retain_mapping() {
                    Some(reference) => self.native_map_reference(
                        reference,
                        if header.op == HostFileOp::MapShared {
                            NativeMapRoute::Window
                        } else {
                            NativeMapRoute::Private
                        },
                    ),
                    None => Served::Refused,
                },
                HostFileOp::Read => match file.retain_io() {
                    Some(lease) if duplicated_stdio_stream(lease.description()) == Some(0) => {
                        self.serve_native_stdio(owner, header, 0, nonblock, input, capacity, waiter)
                    }
                    _ => Served::Refused,
                },
                // A root that saved and restored a stdio stream through the
                // host (`fcntl(1, F_DUPFD)`, `dup3`) leaves its children a
                // duplicated stream. Writes go to the run's stdio sink, as the
                // host write path does for the same description (#1410).
                HostFileOp::Write
                | HostFileOp::Pwrite
                | HostFileOp::Fsync
                | HostFileOp::Syncfs
                | HostFileOp::SyncFileRange
                | HostFileOp::Fstatfs
                | HostFileOp::Fallocate
                | HostFileOp::SetFdTimes
                | HostFileOp::Ftruncate
                | HostFileOp::Fstat
                | HostFileOp::Statx => match file.retain_io() {
                    Some(lease) => match duplicated_stdio_stream(lease.description()) {
                        Some(stream) if header.op == HostFileOp::Write => self.serve_native_stdio(
                            owner, header, stream, nonblock, input, capacity, waiter,
                        ),
                        _ => self.serve_native_open_file(
                            header,
                            lease.description(),
                            input,
                            capacity,
                        ),
                    },
                    None => Served::Refused,
                },
                _ => Served::Refused,
            };
        }
        Served::Refused
    }

    /// The run's own implicit stdio streams: the code the root's implicit
    /// stdio descriptors run.
    #[expect(
        clippy::too_many_arguments,
        reason = "native stdio dispatch carries host-readiness waiter and open flags"
    )]
    fn serve_native_stdio(
        &self,
        owner: &Arc<HostIpc>,
        header: HostFileHeader,
        fd: i32,
        nonblock: bool,
        input: &[u8],
        capacity: usize,
        waiter: Option<carrick_el1_abi::RecordRef>,
    ) -> Served {
        match header.op {
            HostFileOp::Pwrite => Served::errno(carrick_abi::LINUX_ESPIPE),
            HostFileOp::Fsync => Served::errno(carrick_abi::LINUX_EINVAL),
            HostFileOp::Syncfs => Served::value(0),
            HostFileOp::Fallocate | HostFileOp::SyncFileRange => {
                Served::errno(carrick_abi::LINUX_ESPIPE)
            }
            HostFileOp::Fstatfs => {
                let record = super::fs::implicit_stdio_stat_record(self.pty_table(), fd);
                self.serve_native_fstatfs(record)
            }
            HostFileOp::Ftruncate => Served::errno(carrick_abi::LINUX_EINVAL),
            HostFileOp::SetFdTimes => match self.native_times(header) {
                Some([None, None]) => Served::value(0),
                Some(_) => Served::errno(carrick_abi::LINUX_EBADF),
                None => Served::errno(carrick_abi::LINUX_EINVAL),
            },
            HostFileOp::Read if fd == 0 => {
                self.serve_native_stdin_read(owner, nonblock, capacity, waiter)
            }
            HostFileOp::Write => match fd {
                1 | 2 => Served::value(outcome_result(
                    self.fs_view().write_or_defer_stdio_sink(fd, input),
                )),
                // Writing the run's stdin stream is not served yet.
                _ => Served::Refused,
            },
            HostFileOp::Fstat | HostFileOp::Statx => {
                let record = super::fs::implicit_stdio_stat_record(&self.fs.pty_table, fd);
                Served::Reply(0, native_stat_bytes(header.op, &record))
            }
            // lseek on an implicit stdio stream is a pipe/tty seek.
            HostFileOp::Lseek => Served::errno(carrick_abi::LINUX_ESPIPE),
            _ => Served::Refused,
        }
    }

    /// Non-blocking probe + `HostReadinessReactor` wait for a native member's
    /// `read(0, ...)` on implicit host stdin (#4118). Never blocks a carrier
    /// thread: when empty and blocking, samples the member's host-readiness
    /// revision before probing, enrols a dup of the host descriptor on the
    /// shared `HostReadinessReactor`, and returns `Served::HostReadyWait`.
    fn serve_native_stdin_read(
        &self,
        owner: &Arc<HostIpc>,
        nonblock: bool,
        capacity: usize,
        waiter: Option<carrick_el1_abi::RecordRef>,
    ) -> Served {
        let cancel_waiter = || {
            if let Some(record) = waiter {
                self.kernel_binding
                    .read()
                    .kernel()
                    .host_readiness()
                    .cancel(record);
            }
        };
        let Some(super::fs::state::StdioReadiness::Host(host_fd)) =
            self.fs_view().stdio_readiness(0)
        else {
            return Served::Refused;
        };
        if capacity == 0 {
            cancel_waiter();
            return Served::Reply(0, Vec::new());
        }
        // Sample before the non-blocking readiness probe so a level-triggered
        // notification arriving after this check advances the member's queue
        // revision and reruns its park without losing the wake.
        let revision = waiter
            .filter(|_| !nonblock)
            .and_then(|record| owner.host_ready_revision(record));
        let revents = super::net::host_fd_poll_revents(host_fd.raw(), carrick_abi::LINUX_POLLIN);
        if (revents & carrick_abi::LINUX_POLLNVAL) != 0 {
            cancel_waiter();
            return Served::errno(carrick_abi::LINUX_EBADF);
        }
        let ready_mask =
            carrick_abi::LINUX_POLLIN | carrick_abi::LINUX_POLLHUP | carrick_abi::LINUX_POLLERR;
        if (revents & ready_mask) != 0 {
            let mut buf = vec![0u8; capacity];
            // SAFETY: `host_fd` is the carrier's live stdin fd and `poll(0)`
            // just reported readable, hangup, or error so a single read will
            // not block.
            let n = unsafe { libc::read(host_fd.raw(), buf.as_mut_ptr().cast(), buf.len()) };
            if n >= 0 {
                buf.truncate(n as usize);
                cancel_waiter();
                return Served::Reply(n as i64, buf);
            }
            let errno = std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO);
            if errno != libc::EAGAIN && errno != libc::EWOULDBLOCK {
                cancel_waiter();
                return Served::errno(crate::host_to_linux_errno(errno));
            }
        }
        if nonblock {
            cancel_waiter();
            return Served::errno(carrick_abi::LINUX_EAGAIN);
        }
        let (Some(record), Some(revision)) = (waiter, revision) else {
            return Served::Refused;
        };
        // SAFETY: `host_fd` is a valid live host descriptor; duplicate it so
        // the reactor owns its own lifetime.
        let Ok(dup) =
            (unsafe { std::os::fd::BorrowedFd::borrow_raw(host_fd.raw()) }).try_clone_to_owned()
        else {
            return Served::Refused;
        };
        let interests = [crate::host_readiness::HostReadinessInterest {
            source: self.fs_view().stdin_readiness_source(),
            fd: std::os::fd::AsFd::as_fd(&dup),
            events: libc::POLLIN,
        }];
        let reactor = Arc::clone(self.kernel_binding.read().kernel().host_readiness());
        if owner.watch_host_ready(&reactor, record, &interests, None) {
            Served::HostReadyWait(revision)
        } else {
            Served::Refused
        }
    }

    fn serve_native_open_file(
        &self,
        header: HostFileHeader,
        description: &Arc<crate::kernel::FileDescription>,
        input: &[u8],
        capacity: usize,
    ) -> Served {
        match header.op {
            HostFileOp::Fsync | HostFileOp::Syncfs | HostFileOp::SyncFileRange => {
                let fs = self.fs_view();
                if header.op == HostFileOp::SyncFileRange
                    && let Err(errno) = super::FsView::validate_sync_file_range(
                        header.args[0],
                        header.args[1],
                        header.args[2],
                    )
                {
                    return Served::errno(errno);
                }
                match super::FsView::prepare_file_flush(description, header.op) {
                    Ok(Some(fd)) => match fs.flush_retained_file(&fd) {
                        Err(errno) if header.op != HostFileOp::SyncFileRange => {
                            Served::errno(errno)
                        }
                        _ => Served::value(0),
                    },
                    Ok(None) => Served::value(0),
                    Err(errno) => Served::errno(errno),
                }
            }
            HostFileOp::Fallocate => {
                let mode = header.args[0];
                let request =
                    match super::FsView::validate_fallocate(mode, header.args[1], header.args[2]) {
                        Ok(request) => request,
                        Err(errno) => return Served::errno(errno),
                    };
                match self.fs_view().fallocate(description, request) {
                    // ENOSYS is the window shrink fence or an unserved mode:
                    // a counted refusal.
                    Ok(outcome) => served_mutation(outcome),
                    Err(super::DispatchError::Errno(errno)) => Served::errno(errno),
                    Err(_) => Served::Refused,
                }
            }
            HostFileOp::Fstatfs => {
                match self.fs_view().description_stat_record(description, None) {
                    Ok(record) => self.serve_native_fstatfs(record),
                    Err(errno) => Served::errno(errno),
                }
            }
            HostFileOp::Ftruncate => {
                if (header.args[0] as i64) < 0 {
                    return Served::errno(carrick_abi::LINUX_EINVAL);
                }
                if header.args[1] != carrick_abi::LINUX_RLIM_INFINITY {
                    return Served::Refused;
                }
                match self.fs_view().truncate_description(
                    None,
                    description,
                    header.args[0] as i64,
                    false,
                ) {
                    Ok(outcome) => served_mutation(outcome),
                    Err(super::DispatchError::Errno(errno)) => Served::errno(errno),
                    Err(_) => Served::Refused,
                }
            }
            HostFileOp::SetFdTimes => {
                let Some([atime, mtime]) = self.native_times(header) else {
                    return Served::errno(carrick_abi::LINUX_EINVAL);
                };
                if atime.is_none() && mtime.is_none() {
                    return Served::value(0);
                }
                served_mutation(self.fs_view().set_description_times(
                    None,
                    description,
                    super::Fd(header.fd),
                    atime,
                    mtime,
                ))
            }
            HostFileOp::Fstat | HostFileOp::Statx => {
                match self.fs_view().description_stat_record(description, None) {
                    Ok(record) => Served::Reply(0, native_stat_bytes(header.op, &record)),
                    Err(errno) => Served::errno(errno),
                }
            }
            HostFileOp::Read | HostFileOp::Pread | HostFileOp::Getdents64 => {
                self.native_read_into_record(header, description, capacity)
            }
            HostFileOp::Lseek => match self.fs_view().lseek_description(
                description,
                header.args[0] as i64,
                header.args[1],
                None,
            ) {
                Ok(Some(outcome)) => served_outcome(outcome, Vec::new()),
                Ok(None) => Served::errno(carrick_abi::LINUX_EBADF),
                Err(_) => Served::Refused,
            },
            HostFileOp::Write | HostFileOp::Pwrite => {
                let (limit, offset) = if header.op == HostFileOp::Pwrite {
                    let offset = header.args[0] as i64;
                    if offset < 0 {
                        return Served::errno(carrick_abi::LINUX_EINVAL);
                    }
                    (header.args[1], Some(offset))
                } else {
                    (header.args[0], None)
                };
                match self.fs_view().write_description_from_carrier(
                    limit,
                    description,
                    input,
                    offset,
                ) {
                    Ok(super::fs::CarrierWritten::Done(outcome)) => {
                        served_outcome(outcome, Vec::new())
                    }
                    Ok(super::fs::CarrierWritten::NeedsTask) | Err(_) => Served::Refused,
                }
            }
            HostFileOp::MapPrivate => self.native_map_source(description, NativeMapRoute::Private),
            HostFileOp::MapShared => self.native_map_source(description, NativeMapRoute::Window),
            HostFileOp::Openat
            | HostFileOp::GetXattr
            | HostFileOp::ListXattr
            | HostFileOp::SetXattr
            | HostFileOp::Ioctl
            | HostFileOp::Statfs
            | HostFileOp::Faccessat
            | HostFileOp::Newfstatat
            | HostFileOp::Mkdirat
            | HostFileOp::Unlinkat
            | HostFileOp::Symlinkat
            | HostFileOp::Linkat
            | HostFileOp::Utimensat
            | HostFileOp::Truncate
            | HostFileOp::Renameat
            | HostFileOp::Fchdir
            | HostFileOp::Poll
            | HostFileOp::Readlinkat
            | HostFileOp::Fchmod
            | HostFileOp::Fchown
            | HostFileOp::Fchmodat
            | HostFileOp::Fchownat
            | HostFileOp::NetSyscall
            | HostFileOp::EpollSocketCtl
            | HostFileOp::ReleaseWindow
            | HostFileOp::ReadinessSetCtl => Served::Refused,
        }
    }

    fn serve_native_fstatfs(&self, record: super::StatRecord) -> Served {
        let statfs = self.fs_view().filesystem_statfs(record.fs_identity);
        Served::Reply(0, statfs.as_bytes().to_vec())
    }

    /// A ring task's `fchdir` ([`HostFileOp::Fchdir`]): the host task's own
    /// fchdir lookup ([`super::FsView::fchdir_target`]) of the description
    /// the caller's descriptor names, pinned in its ring table now, under
    /// the caller's access context. Replies as the chdir lookup does
    /// ([`native_chdir_lookup`]): the directory's `struct stat`, then the
    /// cwd spelling the ring stores in the caller's row. The implicit stdio
    /// streams are never directories. A resource this venue does not hold
    /// as a description is refused, never guessed.
    fn serve_native_fchdir(
        &self,
        owner: &Arc<HostIpc>,
        table: fd::TableId,
        header: HostFileHeader,
    ) -> Served {
        let fs = self.fs_view();
        self.with_native_description(
            owner,
            table,
            fd::Fd(header.fd),
            None,
            || Served::errno(carrick_abi::LINUX_ENOTDIR),
            |description| {
                let target = match fs.fchdir_target(description) {
                    Ok(target) => target,
                    Err(errno) => return Served::errno(errno),
                };
                let record = match fs.description_stat_record(description, None) {
                    Ok(record) => record,
                    Err(errno) => return Served::errno(errno),
                };
                let mut reply = native_stat_bytes(HostFileOp::Newfstatat, &record);
                reply.extend_from_slice(target.as_bytes());
                Served::Reply(0, reply)
            },
        )
    }

    /// A ring task's `fchmod` or `fchown` ([`HostFileOp::Fchmod`],
    /// [`HostFileOp::Fchown`]) of the description its descriptor names,
    /// pinned in its ring table now: the host task's own cores
    /// ([`super::FsView::chmod_description`],
    /// [`super::FsView::chown_description`]) under the caller's access
    /// context, whose credentials decide EPERM. The ring refused an O_PATH
    /// `fchmod`. The implicit stdio streams have no file behind them and
    /// accept the call, as the host task's fd path does.
    fn serve_native_descriptor_attr(
        &self,
        owner: &Arc<HostIpc>,
        table: fd::TableId,
        header: HostFileHeader,
    ) -> Served {
        let fs = self.fs_view();
        self.with_native_description(
            owner,
            table,
            fd::Fd(header.fd),
            None,
            || Served::value(0),
            |description| {
                served_mutation(if header.op == HostFileOp::Fchmod {
                    fs.chmod_description(None, None, description, header.args[0])
                } else {
                    let (uid, gid) = super::FsView::chown_id_args(header.args[0], header.args[1]);
                    fs.chown_description(None, description, uid, gid)
                })
            },
        )
    }

    /// Serve `header`'s descriptor, pinned in the caller's ring table now,
    /// as the open description it names: `stdio` for one of the run's
    /// implicit stdio streams, `served` for a description this venue holds.
    /// Any other resource is refused, never guessed; a closed descriptor is
    /// EBADF.
    fn with_native_description(
        &self,
        owner: &Arc<HostIpc>,
        table: fd::TableId,
        number: fd::Fd,
        non_file_errno: Option<carrick_abi::LinuxErrno>,
        stdio: impl FnOnce() -> Served,
        served: impl FnOnce(&Arc<crate::kernel::FileDescription>) -> Served,
    ) -> Served {
        match owner.with_pinned_host_resource(table, number, |resource| {
            if resource.downcast_ref::<ImplicitHostStdio>().is_some() {
                return stdio();
            }
            if let Some(file) = resource.downcast_ref::<NativeOpenFile>() {
                return served(&file.description);
            }
            if let Some(hold) = resource.downcast_ref::<crate::kernel::objects::IpcPhysicalHold>() {
                return match hold.retain_io() {
                    Some(lease) => served(lease.description()),
                    None => Served::Refused,
                };
            }
            non_file_errno.map_or(Served::Refused, Served::errno)
        }) {
            Ok(served) => served,
            Err(PinnedHostResourceError::BadFd) => Served::errno(carrick_abi::LINUX_EBADF),
            Err(PinnedHostResourceError::InZone) => {
                non_file_errno.map_or(Served::Refused, Served::errno)
            }
            Err(PinnedHostResourceError::Unavailable) => Served::Refused,
        }
    }

    fn serve_native_xattr(
        &self,
        owner: &Arc<HostIpc>,
        table: fd::TableId,
        header: HostFileHeader,
        input: &[u8],
        capacity: usize,
    ) -> Served {
        use carrick_core_abi::host_file::{XATTR_DESCRIPTOR, XATTR_NOFOLLOW};
        let split = |input: &[u8]| input.iter().position(|&byte| byte == 0);
        let Some(path_len) = split(input) else {
            return Served::Refused;
        };
        let (path, payload) = (&input[..path_len], &input[path_len + 1..]);
        let follow = header.flags & XATTR_NOFOLLOW == 0;
        let fs = self.fs_view();
        let serve = |path: Result<String, carrick_abi::LinuxErrno>,
                     held: Option<&Arc<crate::kernel::FileDescription>>| {
            let resolved = match path {
                Ok(path) => path,
                Err(errno) => return Served::errno(errno),
            };
            let bytes = if header.op == HostFileOp::ListXattr && payload.is_empty() {
                fs.list_xattr_bytes(&resolved, follow)
            } else if let Some(name_len) = split(payload) {
                let (name, value) = (&payload[..name_len], &payload[name_len + 1..]);
                let Ok(name) = std::str::from_utf8(name) else {
                    return Served::errno(carrick_abi::LINUX_EINVAL);
                };
                match header.op {
                    HostFileOp::GetXattr if value.is_empty() => {
                        fs.get_xattr_bytes(&resolved, name, follow)
                    }
                    HostFileOp::SetXattr => {
                        return match fs.set_xattr_bytes(
                            &resolved,
                            held,
                            name,
                            header.args[0],
                            follow,
                            || Ok(value),
                        ) {
                            Ok(outcome) => served_mutation(outcome),
                            Err(super::DispatchError::Errno(errno)) => Served::errno(errno),
                            Err(_) => Served::Refused,
                        };
                    }
                    _ => return Served::Refused,
                }
            } else {
                return Served::Refused;
            };
            match bytes {
                Ok(bytes) if capacity == 0 => Served::value(bytes.len() as i64),
                Ok(bytes) if bytes.len() <= capacity => Served::Reply(bytes.len() as i64, bytes),
                Ok(_) => Served::errno(carrick_abi::LINUX_ERANGE),
                Err(errno) => Served::errno(errno),
            }
        };
        if header.flags == XATTR_DESCRIPTOR && path.is_empty() {
            let unsupported = carrick_abi::LINUX_EOPNOTSUPP;
            self.with_native_description(
                owner,
                table,
                fd::Fd(header.fd),
                Some(unsupported),
                || Served::errno(unsupported),
                |description| {
                    serve(
                        super::FsView::description_xattr_path(description),
                        Some(description),
                    )
                },
            )
        } else if header.flags & !XATTR_NOFOLLOW == 0 {
            serve(
                fs.resolve_xattr_path(&carrick_vfs::pathcodec::encode_bytes(path), follow),
                None,
            )
        } else {
            Served::Refused
        }
    }

    fn serve_native_ioctl(
        &self,
        owner: &Arc<HostIpc>,
        table: fd::TableId,
        header: HostFileHeader,
        input: &[u8],
        capacity: usize,
    ) -> Served {
        use carrick_abi::{LINUX_EBADF, LINUX_ENOTTY, LINUX_FIONBIO, LINUX_FIONREAD};
        use carrick_personality_linux::native_host_file::{HostIoctl, host_ioctl};

        let request = header.args[0];
        match host_ioctl(request) {
            Some(HostIoctl::Get(want)) if input.is_empty() && capacity == want => {}
            Some(HostIoctl::Set(want)) if input.len() == want && capacity == 0 => {}
            Some(_) => return Served::Refused,
            // Not an allowlisted request: refuse (the guest side leaves it unrouted),
            // never a served ENOTTY.
            None => return Served::Refused,
        }
        let fd = fd::Fd(header.fd);
        if request == LINUX_FIONBIO {
            let Ok(bytes) = <[u8; 4]>::try_from(input) else {
                return Served::Refused;
            };
            return match owner.set_host_nonblock(table, fd, i32::from_le_bytes(bytes) != 0) {
                Ok(()) => Served::value(0),
                Err(PinnedHostResourceError::BadFd) => Served::errno(LINUX_EBADF),
                Err(PinnedHostResourceError::InZone) => Served::errno(LINUX_ENOTTY),
                Err(PinnedHostResourceError::Unavailable) => Served::Refused,
            };
        }
        let serve = |descriptor: &crate::kernel::FileDescription| {
            if let Some(stream) = duplicated_stdio_stream(descriptor) {
                return Self::native_ioctl_fd(stream, request, input);
            }
            let open = descriptor.inspect_kind(|kind| {
                use super::fd_table::OpenDescription;
                match kind {
                    OpenDescription::HostPipe { host_fd, .. }
                    | OpenDescription::HostFile { host_fd, .. }
                    | OpenDescription::HostSocket { host_fd, .. } => {
                        Some(Self::native_ioctl_fd(host_fd.raw(), request, input))
                    }
                    _ => None,
                }
            });
            open.flatten().unwrap_or_else(|| {
                if request == LINUX_FIONREAD {
                    Served::Reply(0, 0i32.to_le_bytes().to_vec())
                } else {
                    Served::errno(LINUX_ENOTTY)
                }
            })
        };
        let result = owner.with_pinned_host_resource(table, fd, |resource| {
            if let Some(stdio) = resource.downcast_ref::<ImplicitHostStdio>() {
                return Self::native_ioctl_fd(stdio.fd.0, request, input);
            }
            if let Some(open) = resource.downcast_ref::<NativeOpenFile>() {
                return serve(&open.description);
            }
            if let Some(hold) = resource.downcast_ref::<crate::kernel::objects::IpcPhysicalHold>() {
                return hold
                    .retain_io()
                    .map_or(Served::Refused, |lease| serve(lease.description()));
            }
            Served::errno(LINUX_ENOTTY)
        });
        match result {
            Ok(served) => served,
            Err(PinnedHostResourceError::BadFd) => Served::errno(LINUX_EBADF),
            Err(PinnedHostResourceError::InZone) => Served::errno(LINUX_ENOTTY),
            Err(PinnedHostResourceError::Unavailable) => Served::Refused,
        }
    }

    fn native_ioctl_fd(fd: i32, request: u64, input: &[u8]) -> Served {
        use super::fs::ioctl::{linux_termio_bytes, merge_linux_termio};
        use crate::host_tty;
        use carrick_abi::{
            LINUX_ENOTTY, LINUX_FIONREAD, LINUX_TCGETA, LINUX_TCGETS, LINUX_TCGETS2, LINUX_TCSETA,
            LINUX_TCSETAF, LINUX_TCSETAW, LINUX_TERMIOS_KERNEL_SIZE, LINUX_TERMIOS2_SIZE,
            LINUX_TIOCGWINSZ, LINUX_TIOCSWINSZ, LinuxTermios, LinuxWinsize,
        };

        if request == LINUX_FIONREAD {
            let mut available: libc::c_int = 0;
            // SAFETY: the resource pin keeps fd open, and available is valid for this ioctl.
            let result = unsafe { libc::ioctl(fd, libc::FIONREAD, &mut available) };
            return if result == -1 {
                Served::errno(crate::host_to_linux_errno(carrick_portable::errno()))
            } else {
                Served::Reply(0, available.to_le_bytes().to_vec())
            };
        }
        let Some(termios) = host_tty::get_host_termios(fd) else {
            return Served::errno(LINUX_ENOTTY);
        };
        match request {
            LINUX_TCGETS => {
                Served::Reply(0, termios.as_bytes()[..LINUX_TERMIOS_KERNEL_SIZE].to_vec())
            }
            LINUX_TCGETS2 => Served::Reply(0, termios.as_bytes().to_vec()),
            LINUX_TCGETA => Served::Reply(0, linux_termio_bytes(&termios).to_vec()),
            LINUX_TIOCGWINSZ => host_tty::get_host_winsize(fd).map_or_else(
                || Served::errno(LINUX_ENOTTY),
                |size| Served::Reply(0, size.as_bytes().to_vec()),
            ),
            LINUX_TIOCSWINSZ => {
                let Ok(size) = LinuxWinsize::read_from_bytes(input) else {
                    return Served::Refused;
                };
                let size = libc::winsize {
                    ws_row: size.ws_row,
                    ws_col: size.ws_col,
                    ws_xpixel: size.ws_xpixel,
                    ws_ypixel: size.ws_ypixel,
                };
                // SAFETY: fd is a live terminal and size has the host ioctl layout.
                let result = host_tty::with_sigttou_blocked(true, || unsafe {
                    libc::ioctl(fd, libc::TIOCSWINSZ, &size)
                });
                if result == -1 {
                    Served::errno(crate::host_to_linux_errno(carrick_portable::errno()))
                } else {
                    Served::value(0)
                }
            }
            _ => {
                let updated = if matches!(request, LINUX_TCSETA | LINUX_TCSETAW | LINUX_TCSETAF) {
                    match merge_linux_termio(&termios, input) {
                        Ok(termios) => termios,
                        Err(errno) => return Served::errno(errno),
                    }
                } else {
                    let mut padded = [0; LINUX_TERMIOS2_SIZE];
                    padded[..input.len()].copy_from_slice(input);
                    let Ok(termios) = LinuxTermios::read_from_bytes(&padded) else {
                        return Served::Refused;
                    };
                    termios
                };
                if host_tty::with_sigttou_blocked(true, || {
                    host_tty::set_host_termios_tracking(fd, &updated)
                }) {
                    Served::value(0)
                } else {
                    Served::errno(crate::host_to_linux_errno(carrick_portable::errno()))
                }
            }
        }
    }

    fn serve_native_path_request(
        &self,
        owner: &Arc<HostIpc>,
        table: fd::TableId,
        mut header: HostFileHeader,
        path: &str,
        capacity: usize,
        waiter: Option<carrick_el1_abi::RecordRef>,
    ) -> Served {
        let (first_path, second_path) = match header.op {
            HostFileOp::Renameat | HostFileOp::Linkat | HostFileOp::Symlinkat => {
                let Some((first, second)) = native_path_pair(path) else {
                    return Served::Refused;
                };
                if header.op == HostFileOp::Symlinkat {
                    (second, None)
                } else {
                    (first, Some(second))
                }
            }
            _ => (path, None),
        };
        let base = |number, name: &str| {
            (number != LINUX_AT_FDCWD as i32 && !name.starts_with('/')).then_some(fd::Fd(number))
        };
        let first = base(header.fd, first_path);
        header.fd = first.map_or(LINUX_AT_FDCWD as i32, |fd| fd.0);
        let second = if let Some(second_path) = second_path {
            let Some(second_fd) =
                carrick_core_abi::host_file::decode_second_path_fd(header.args[0])
            else {
                return Served::Refused;
            };
            base(second_fd.unwrap_or(LINUX_AT_FDCWD as i32), second_path)
        } else {
            None
        };
        let run = |first_base, second_base| {
            let mut fs = self.fs_view();
            fs.native_path_bases = [first_base, second_base];
            self.serve_native_path(owner, table, (header, waiter), (path, capacity), fs, second)
        };
        let with_second = |first_base| match second.filter(|second| Some(*second) != first) {
            Some(number) => self.with_native_description(
                owner,
                table,
                number,
                Some(carrick_abi::LINUX_ENOTDIR),
                || Served::errno(carrick_abi::LINUX_ENOTDIR),
                |description| run(first_base, Some((number, Arc::clone(description)))),
            ),
            None => run(first_base, None),
        };
        match first {
            Some(number) => self.with_native_description(
                owner,
                table,
                number,
                Some(carrick_abi::LINUX_ENOTDIR),
                || Served::errno(carrick_abi::LINUX_ENOTDIR),
                |description| with_second(Some((number, Arc::clone(description)))),
            ),
            None => with_second(None),
        }
    }

    fn serve_native_path(
        &self,
        owner: &Arc<HostIpc>,
        table: fd::TableId,
        (header, waiter): (HostFileHeader, Option<carrick_el1_abi::RecordRef>),
        (path, capacity): (&str, usize),
        fs: super::FsView<'_>,
        second: Option<fd::Fd>,
    ) -> Served {
        let dirfd = header.fd as i64 as u64;
        let second_dirfd = second.map_or(LINUX_AT_FDCWD, |fd| fd.0 as i64 as u64);
        match header.op {
            HostFileOp::Statfs => match fs.path_statfs(path) {
                Ok(statfs) => Served::Reply(0, statfs.as_bytes().to_vec()),
                Err(errno) => Served::errno(errno),
            },
            HostFileOp::Renameat => {
                let Some((old, new)) = native_path_pair(path) else {
                    return Served::Refused;
                };
                let flags = u64::from(header.flags);
                if flags
                    & !(carrick_abi::LINUX_RENAME_NOREPLACE | carrick_abi::LINUX_RENAME_EXCHANGE)
                    != 0
                    || flags
                        == (carrick_abi::LINUX_RENAME_NOREPLACE
                            | carrick_abi::LINUX_RENAME_EXCHANGE)
                {
                    return Served::errno(carrick_abi::LINUX_EINVAL);
                }
                match fs.rename_paths(
                    None,
                    super::fs::directory::RenameAtRequest {
                        olddirfd: dirfd,
                        oldpath: old,
                        newdirfd: second_dirfd,
                        newpath: new,
                        flags,
                        target_tid: None,
                    },
                ) {
                    Ok(outcome) => served_mutation(outcome),
                    Err(super::DispatchError::Errno(errno)) => Served::errno(errno),
                    Err(_) => Served::Refused,
                }
            }
            HostFileOp::Fchmodat | HostFileOp::Fchownat => {
                let flags = u64::from(header.flags);
                if flags & !carrick_abi::LINUX_AT_SYMLINK_NOFOLLOW != 0 {
                    return Served::errno(carrick_abi::LINUX_EINVAL);
                }
                let nofollow = flags != 0;
                let served = if header.op == HostFileOp::Fchmodat {
                    fs.chmod_path(None, dirfd, path, header.args[0], nofollow)
                } else {
                    let (uid, gid) = super::FsView::chown_id_args(header.args[0], header.args[1]);
                    fs.chown_path(None, dirfd, path, uid, gid, nofollow)
                };
                match served {
                    Ok(outcome) => served_mutation(outcome),
                    Err(super::DispatchError::Errno(errno)) => Served::errno(errno),
                    Err(_) => Served::Refused,
                }
            }
            HostFileOp::Truncate => {
                if (header.args[0] as i64) < 0 {
                    return Served::errno(carrick_abi::LINUX_EINVAL);
                }
                if header.args[1] != carrick_abi::LINUX_RLIM_INFINITY {
                    return Served::Refused;
                }
                match fs.truncate_path(None, path, header.args[0] as i64) {
                    Ok(outcome) => served_mutation(outcome),
                    Err(super::DispatchError::Errno(errno)) => Served::errno(errno),
                    Err(_) => Served::Refused,
                }
            }
            HostFileOp::Utimensat => {
                let Some([atime, mtime]) = self.native_times(header) else {
                    return Served::errno(carrick_abi::LINUX_EINVAL);
                };
                let flags = header.flags & !carrick_core_abi::host_file::UTIMENS_NULL_TIMES;
                match fs.set_path_times(None, dirfd, path, atime, mtime, u64::from(flags)) {
                    Ok(outcome) => served_mutation(outcome),
                    Err(super::DispatchError::Errno(errno)) => Served::errno(errno),
                    Err(_) => Served::Refused,
                }
            }
            HostFileOp::Linkat => {
                let Some((old, new)) = native_path_pair(path) else {
                    return Served::Refused;
                };
                match fs.link_paths(None, dirfd, old, second_dirfd, new, u64::from(header.flags)) {
                    Ok(outcome) => served_mutation(outcome),
                    Err(super::DispatchError::Errno(errno)) => Served::errno(errno),
                    Err(_) => Served::Refused,
                }
            }
            HostFileOp::Symlinkat => {
                let Some((target, path)) = native_path_pair(path) else {
                    return Served::Refused;
                };
                match fs.symlink_path(None, target, dirfd, path) {
                    Ok(outcome) => served_mutation(outcome),
                    Err(super::DispatchError::Errno(errno)) => Served::errno(errno),
                    Err(_) => Served::Refused,
                }
            }
            HostFileOp::Unlinkat => {
                if u64::from(header.flags) & !carrick_abi::LINUX_AT_REMOVEDIR != 0 {
                    return Served::errno(carrick_abi::LINUX_EINVAL);
                }
                match fs.unlink_path(
                    None,
                    dirfd,
                    path,
                    u64::from(header.flags) & carrick_abi::LINUX_AT_REMOVEDIR != 0,
                ) {
                    Ok(outcome) => served_mutation(outcome),
                    Err(super::DispatchError::Errno(errno)) => Served::errno(errno),
                    Err(_) => Served::Refused,
                }
            }
            HostFileOp::Mkdirat => match fs.mkdir_path(None, dirfd, path, header.args[0]) {
                Ok(outcome) => served_mutation(outcome),
                Err(super::DispatchError::Errno(errno)) => Served::errno(errno),
                Err(_) => Served::Refused,
            },
            HostFileOp::Readlinkat => {
                if let Err(errno) = fs.readlink_trailing_slash(fd::Fd(header.fd), path) {
                    return Served::errno(errno);
                }
                let resolved = match fs.resolve_at_path(dirfd, path) {
                    Ok(path) => path,
                    Err(errno) => return Served::errno(errno),
                };
                let visible_self = u32::try_from(header.args[0]).ok().filter(|&pid| pid != 0);
                match fs.readlink_path_target(&resolved, visible_self) {
                    Ok(target) => {
                        let mut bytes = carrick_vfs::pathcodec::decode_to_bytes(&target);
                        bytes.truncate(capacity);
                        Served::Reply(bytes.len() as i64, bytes)
                    }
                    Err(errno) if errno == carrick_abi::LINUX_ENOSYS => Served::Refused,
                    Err(errno) => Served::errno(errno),
                }
            }
            HostFileOp::Faccessat => {
                let (mode, flags) = (header.args[0], u64::from(header.flags));
                if carrick_abi::LinuxAccessMode::from_bits(mode).is_none()
                    || !super::format_stat::linux_access_flags_are_supported(flags)
                {
                    return Served::errno(carrick_abi::LINUX_EINVAL);
                }
                let resolved = match fs.resolve_at_path(dirfd, path) {
                    Ok(resolved) => resolved,
                    Err(errno) => return Served::errno(errno),
                };
                let target = if flags & carrick_abi::LINUX_AT_SYMLINK_NOFOLLOW == 0 {
                    match fs.canonicalize_following(&resolved) {
                        Ok(target) => target,
                        Err(errno) => return Served::errno(errno),
                    }
                } else {
                    resolved
                };
                match fs.access_resolved_path(None, &target, mode, flags) {
                    DispatchOutcome::Errno { errno } if errno == carrick_abi::LINUX_ENOSYS => {
                        Served::Refused
                    }
                    outcome => Served::value(outcome_result(outcome)),
                }
            }
            HostFileOp::Newfstatat | HostFileOp::Statx => {
                let flags = u64::from(header.flags);
                let valid = if header.op == HostFileOp::Statx {
                    super::format_stat::linux_statx_flags_are_supported(flags)
                        && header.args[0] & carrick_abi::LINUX_STATX_RESERVED == 0
                } else {
                    flags
                        & !(carrick_abi::LINUX_AT_SYMLINK_NOFOLLOW
                            | carrick_abi::LINUX_AT_EMPTY_PATH
                            | carrick_abi::LINUX_AT_NO_AUTOMOUNT)
                        == 0
                };
                if !valid {
                    return Served::errno(carrick_abi::LINUX_EINVAL);
                }
                if header.op == HostFileOp::Newfstatat
                    && capacity > carrick_personality_linux::native_host_file::LINUX_STAT_BYTES
                {
                    return native_chdir_lookup(&fs, path);
                }
                if !path.is_empty()
                    && let Ok(resolved) = fs.resolve_at_path(dirfd, path)
                    && let Some(target) = crate::vfs::proc::parse_proc_syscall_target(&resolved)
                {
                    let kernel = Arc::clone(self.kernel_binding.read().kernel());
                    return match super::fs::resolve_native_proc_syscall_stat(
                        &kernel,
                        Some(owner),
                        waiter,
                        target,
                    ) {
                        Some((uid, gid)) => {
                            let record = super::StatRecord::synthetic_owned(
                                &resolved,
                                0,
                                carrick_abi::LINUX_S_IFREG | 0o400,
                                uid,
                                gid,
                            );
                            Served::Reply(0, native_stat_bytes(header.op, &record))
                        }
                        None => Served::errno(carrick_abi::LINUX_ENOENT),
                    };
                }
                match fs.path_stat_record_for(None, dirfd, path, flags) {
                    Ok(record) => Served::Reply(0, native_stat_bytes(header.op, &record)),
                    // A caller-relative synthetic answer: unrouted.
                    Err(super::DispatchError::Errno(errno))
                        if errno == carrick_abi::LINUX_ENOSYS =>
                    {
                        Served::Refused
                    }
                    Err(super::DispatchError::Errno(errno)) => Served::errno(errno),
                    Err(_) => Served::Refused,
                }
            }
            HostFileOp::Openat => {
                let flags = header.args[0];
                let mut native = NativeOpenSink {
                    owner: Arc::clone(owner),
                    table,
                    flags,
                    waiter,
                    refused: false,
                };
                let reporter = crate::compat::CompatReporter::default();
                let opened = fs.open_with_sink(
                    &mut super::fs::OpenSink::Native(&mut native),
                    super::fs::OpenAtArgs {
                        dirfd,
                        path,
                        flags,
                        mode: header.args[1],
                    },
                    &reporter,
                );
                match opened {
                    _ if native.refused => Served::Refused,
                    Ok(outcome) => served_outcome(outcome, Vec::new()),
                    Err(super::DispatchError::Errno(errno)) => Served::errno(errno),
                    Err(_) => Served::Refused,
                }
            }
            _ => Served::Refused,
        }
    }

    fn native_times(&self, header: HostFileHeader) -> Option<[Option<(i64, i64)>; 2]> {
        let null_times = header.flags & carrick_core_abi::host_file::UTIMENS_NULL_TIMES != 0;
        let flags = header.flags & !carrick_core_abi::host_file::UTIMENS_NULL_TIMES;
        if u64::from(flags) & !carrick_abi::LINUX_AT_SYMLINK_NOFOLLOW != 0 {
            return None;
        }
        let clock = self.container();
        if null_times {
            let now = super::format_time::now_realtime_timespec(clock.clock());
            return Some([Some(now); 2]);
        }
        let [asec, ansec, msec, mnsec] = header.args;
        let times = [
            carrick_abi::LinuxTimespec {
                tv_sec: asec as i64,
                tv_nsec: ansec as i64,
            },
            carrick_abi::LinuxTimespec {
                tv_sec: msec as i64,
                tv_nsec: mnsec as i64,
            },
        ];
        if !times
            .into_iter()
            .all(super::format_time::linux_utimensat_timespec_is_valid)
        {
            return None;
        }
        Some(times.map(|time| super::format_time::resolve_utimensat_timespec(clock.clock(), time)))
    }

    /// Retain a carrier-opened regular file as a private-mapping byte source.
    /// A directory has no mmap operation (ENODEV, as Linux).
    fn native_map_source(
        &self,
        description: &Arc<crate::kernel::FileDescription>,
        route: NativeMapRoute,
    ) -> Served {
        let Some(reference) =
            description.retain_mapping(crate::kernel::objects::MappingAdmission::Descriptor)
        else {
            return Served::errno(carrick_abi::LINUX_EBADF);
        };
        self.native_map_reference(reference, route)
    }

    /// A `MAP_SHARED|MAP_ANONYMOUS` mapping's object (#3176): a fresh,
    /// zero-filled, unlinked host file of the mapping's page-rounded length,
    /// retained as a shared window source exactly as a writable `MAP_SHARED`
    /// file mapping is. mmap(2): every process that maps it, a forked child
    /// included, stores into the same pages. Linux backs it with a shmem
    /// object that `/proc/self/maps` names `/dev/zero (deleted)`; the
    /// object outlives the call only through its mapping reference, as a
    /// file mapped and then closed does.
    fn native_map_shared_anonymous(&self, length: u64) -> Served {
        const PAGE: u64 = 4096;
        let Some(size) = length
            .checked_next_multiple_of(PAGE)
            .filter(|size| *size != 0)
            .and_then(|size| libc::off_t::try_from(size).ok())
        else {
            return Served::errno(carrick_abi::LINUX_EINVAL);
        };
        let Some(host_file) = super::fd_table::create_unlinked_host_file("shmem") else {
            return Served::errno(carrick_abi::LINUX_ENOMEM);
        };
        use std::os::fd::{AsRawFd, IntoRawFd};
        // SAFETY: `host_file` is a fresh descriptor this call owns.
        if unsafe { libc::ftruncate(host_file.as_raw_fd(), size) } != 0 {
            return Served::errno(carrick_abi::LINUX_ENOMEM);
        }
        let description = super::OpenDescription::HostFile {
            base: super::fd_table::OpenDescriptionBase::new(carrick_abi::LINUX_O_RDWR)
                .with_fs_identity(carrick_vfs::FsIdentity::Tmpfs),
            host_fd: super::fd_table::HostFdRef::new(host_file.into_raw_fd()),
            metadata: carrick_vfs::rootfs::RootFsMetadata {
                path: std::path::PathBuf::from("/dev/zero (deleted)"),
                kind: carrick_vfs::rootfs::RootFsEntryKind::File,
                mode: 0o600,
                size: size as usize,
            },
            writable: true,
        };
        // One transient descriptor reference admits the mapping and is then
        // dropped, as `open`, `mmap`, `close` would leave it: the mapping
        // reference alone keeps the object.
        let file = super::fd_table::kernel_file_description(
            Arc::new(parking_lot::RwLock::new(description)),
            carrick_abi::LINUX_O_RDWR,
        );
        file.retain_fd_ref();
        let reference = file.retain_mapping(crate::kernel::objects::MappingAdmission::Descriptor);
        file.release_fd_ref();
        let Some(reference) = reference else {
            return Served::errno(carrick_abi::LINUX_ENOMEM);
        };
        self.native_map_reference(reference, NativeMapRoute::Window)
    }

    fn native_map_reference(
        &self,
        reference: Arc<crate::kernel::objects::MappedFileReference>,
        route: NativeMapRoute,
    ) -> Served {
        let description = reference.description();
        if description.common().status_flags() & carrick_abi::LINUX_O_PATH != 0 {
            return Served::errno(carrick_abi::LINUX_EBADF);
        }
        let access = description.common().status_flags() & carrick_abi::LINUX_O_ACCMODE;
        if access == carrick_abi::LINUX_O_WRONLY {
            return Served::errno(carrick_abi::LINUX_EACCES);
        }
        // mmap(2): EACCES for a MAP_SHARED, PROT_WRITE mapping of a
        // description that is not open read-write.
        if route == NativeMapRoute::Window && access != carrick_abi::LINUX_O_RDWR {
            return Served::errno(carrick_abi::LINUX_EACCES);
        }
        let label = match description.inspect_kind(|open| match open {
            // A window maps the host file's own pages: only a host file has
            // them. Any other kind is unrouted, never a private snapshot.
            crate::dispatch::OpenDescription::File { .. } if route == NativeMapRoute::Window => {
                None
            }
            crate::dispatch::OpenDescription::File { path, .. } => Some(Some(path.clone())),
            crate::dispatch::OpenDescription::HostFile { metadata, .. } => {
                Some(Some(metadata.path.to_string_lossy().into_owned()))
            }
            crate::dispatch::OpenDescription::Directory { .. } => Some(None),
            _ => None,
        }) {
            Some(Some(Some(label))) => label,
            Some(Some(None)) => return Served::errno(carrick_abi::LINUX_ENODEV),
            _ => return Served::Refused,
        };
        // Read the host file's `(st_dev, st_ino)` for shared windows (shrink
        // fence + futex object keying) and private-copied host-file metadata;
        // `SHARED_READ_ONLY` snapshots remain unrouted for shared futexes in
        // `shared_futex_mapping` until read-only shared maps are live windows.
        let object = host_file_object_identity(description);
        if route == NativeMapRoute::Window && object.is_none() {
            return Served::Refused;
        }
        match self.mem().retain_native_private_source(reference, label) {
            Some((source, identity)) => Served::Source(
                source,
                carrick_core_abi::host_file::MapSourceObjectReply {
                    source: carrick_core_abi::host_file::MapSourceReply {
                        handle: identity.handle(),
                        generation: identity.generation(),
                    },
                    object,
                },
            ),
            None => Served::errno(carrick_abi::LINUX_ENOMEM),
        }
    }

    /// `read`, `pread64` or `getdents64` on a venue-opened description: the
    /// dispatcher's own description cores, writing into the record's output
    /// area through a carrier buffer.
    fn native_read_into_record(
        &self,
        header: HostFileHeader,
        description: &Arc<crate::kernel::FileDescription>,
        capacity: usize,
    ) -> Served {
        let mut buffer = super::outcome::LinearMemory::new(CARRIER_BUFFER_BASE, vec![0; capacity]);
        let fs = self.fs_view();
        let outcome = match header.op {
            HostFileOp::Read => {
                let nonblocking =
                    LinuxOpenFlags::from_bits_truncate(description.common().status_flags())
                        .contains(LinuxOpenFlags::NONBLOCK);
                fs.read_description(
                    &mut buffer,
                    description,
                    CARRIER_BUFFER_BASE,
                    capacity,
                    nonblocking,
                    None,
                )
            }
            HostFileOp::Pread => fs.pread_description(
                super::fs::IoCaller::CarrierBuffer,
                &mut buffer,
                description,
                CARRIER_BUFFER_BASE,
                capacity,
                header.args[0] as usize,
                &|| {
                    Some(super::WaitFdAuthority::internal(
                        super::InternalWaitKind::HostReadiness,
                    ))
                },
                None,
                None,
            ),
            HostFileOp::Getdents64 => {
                let Some(lease) = description.retain_fd_lease() else {
                    return Served::errno(carrick_abi::LINUX_EBADF);
                };
                fs.read_directory(
                    super::fs::directory::DirectoryReadCaller::CarrierBuffer,
                    &mut buffer,
                    crate::kernel::FileSlot::new(Arc::clone(description), 0),
                    lease,
                    carrick_guest_mem::GuestVa::new(CARRIER_BUFFER_BASE),
                    capacity,
                )
            }
            _ => return Served::Refused,
        };
        match outcome {
            Ok(outcome) => served_outcome(outcome, buffer.bytes),
            Err(_) => Served::Refused,
        }
    }
}

/// Where a carrier buffer sits in the description cores' notional address
/// space: page aligned, so their page-granular batching starts on a page.
const CARRIER_BUFFER_BASE: u64 = 0x1_0000;

/// A description core's outcome as a reply: a byte count returns that prefix
/// of `bytes` as output; an errno or offset returns no output; anything else
/// (a wait) cannot arise for a venue-opened file and is refused exactly.
fn served_outcome(outcome: DispatchOutcome, mut bytes: Vec<u8>) -> Served {
    match outcome {
        DispatchOutcome::Returned { value } => {
            match usize::try_from(value) {
                Ok(len) if len <= bytes.len() => bytes.truncate(len),
                _ => bytes.clear(),
            }
            Served::Reply(value, bytes)
        }
        DispatchOutcome::Errno { errno } => Served::errno(errno),
        _ => Served::Refused,
    }
}

fn served_mutation(outcome: DispatchOutcome) -> Served {
    match outcome {
        DispatchOutcome::Errno { errno } if errno == carrick_abi::LINUX_ENOSYS => Served::Refused,
        outcome => served_outcome(outcome, Vec::new()),
    }
}

fn native_path_pair(input: &str) -> Option<(&str, &str)> {
    let (first, second) = input.split_once('\0')?;
    (!second.contains('\0')).then_some((first, second))
}

fn native_stat_bytes(op: HostFileOp, record: &super::StatRecord) -> Vec<u8> {
    if op == HostFileOp::Statx {
        super::format_stat::linux_statx(record).as_bytes().to_vec()
    } else {
        super::format_stat::linux_stat(record).as_bytes().to_vec()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kernel::ids::ObjectIdRegistry;
    use crate::kernel::{FileDescription, FileSlotNumber};
    use crate::linux_abi::{LINUX_ENODATA, LINUX_EROFS, LINUX_O_RDONLY, LinuxStat};
    use carrick_core_abi::host_file::{self, HostFileHeader};
    use carrick_el1_abi::ipc_tables::IpcTableMap;

    const FDCWD: i32 = LINUX_AT_FDCWD as i32;

    fn map() -> &'static IpcTableMap {
        // SAFETY: zero-initialized atomics, alive for the test process, used
        // only through their synchronized API.
        carrick_test_support::ZeroedBox::leak(unsafe {
            carrick_test_support::ZeroedBox::<IpcTableMap>::new_zeroed()
        })
    }

    struct Fixture {
        dispatcher: SyscallDispatcher,
        owner: Arc<HostIpc>,
        table: [u64; 3],
        _rootfs: Option<tempfile::TempDir>,
        _upper: Option<tempfile::TempDir>,
    }

    /// An ubuntu-shaped rootfs: `/lib -> usr/lib`, `usr/lib/libc.so.6`,
    /// `etc/ld.so.cache`, and an empty `/tmp`.
    fn rootfs() -> tempfile::TempDir {
        let lower = tempfile::tempdir().unwrap();
        let root = lower.path();
        std::fs::create_dir_all(root.join("usr/lib")).unwrap();
        std::fs::create_dir_all(root.join("etc")).unwrap();
        std::fs::create_dir_all(root.join("tmp")).unwrap();
        std::os::unix::fs::symlink("usr/lib", root.join("lib")).unwrap();
        std::fs::write(root.join("usr/lib/libc.so.6"), b"\x7fELF-libc-bytes").unwrap();
        std::fs::write(root.join("etc/ld.so.cache"), b"cache").unwrap();
        lower
    }

    /// The root's published namespace (implicit stdio plus a regular host
    /// file at fd 3), as a native fork child inherits it.
    fn fixture_with(dispatcher: SyscallDispatcher, rootfs: Option<tempfile::TempDir>) -> Fixture {
        fixture_with_owner(dispatcher, rootfs, |_| {
            Arc::new(HostIpc::new(1 << 20).unwrap())
        })
    }

    fn fixture_with_owner(
        dispatcher: SyscallDispatcher,
        rootfs: Option<tempfile::TempDir>,
        owner: impl FnOnce(&crate::kernel::KernelContext) -> Arc<HostIpc>,
    ) -> Fixture {
        let context = dispatcher.capture_one_task_context().unwrap();
        let owner = owner(&context);
        let files = context.resources().files();
        let ids = ObjectIdRegistry::new();
        let regular = Arc::new(FileDescription::regular(ids.file_description_id().unwrap()));
        regular.retain_fd_ref();
        files.install(FileSlotNumber::for_open_fd(3).unwrap(), regular, false);
        let map = map();
        files.publish_ipc(Arc::clone(&owner), map).unwrap();
        let raw = map.lookup(files.id().raw()).unwrap();
        Fixture {
            dispatcher,
            owner,
            table: [raw.authority, raw.index, raw.generation],
            _rootfs: rootfs,
            _upper: None,
        }
    }

    fn fixture() -> Fixture {
        fixture_with(SyscallDispatcher::new(), None)
    }

    fn rootfs_fixture() -> Fixture {
        let lower = rootfs();
        let rootfs = carrick_vfs::rootfs::RootFs::from_immutable_host_dir(lower.path()).unwrap();
        fixture_with(SyscallDispatcher::with_rootfs(rootfs), Some(lower))
    }

    /// The writable upper a run uses: in memory, or a host directory
    /// (`--fs host`, whose files are host-fd descriptions).
    #[derive(Clone, Copy, Debug)]
    enum Upper {
        Memory,
        Host,
    }

    fn writable_fixture(upper: Upper) -> Fixture {
        writable_fixture_over(upper, rootfs())
    }

    /// [`writable_fixture`] over a caller-built immutable `lower`.
    fn writable_fixture_over(upper: Upper, lower: tempfile::TempDir) -> Fixture {
        let rootfs = carrick_vfs::rootfs::RootFs::from_immutable_host_dir(lower.path()).unwrap();
        let mut dispatcher = SyscallDispatcher::with_rootfs(rootfs);
        let scratch = match upper {
            Upper::Memory => None,
            Upper::Host => {
                let scratch = tempfile::tempdir().unwrap();
                dispatcher.set_fs_backend(Box::new(
                    carrick_vfs::fs_backend::HostFsBackend::from_path(scratch.path()).unwrap(),
                ));
                Some(scratch)
            }
        };
        let mut fixture = fixture_with(dispatcher, Some(lower));
        fixture._upper = scratch;
        fixture
    }

    /// A caller's access context as its ring task row holds it: values,
    /// read once from a task's credentials and filesystem context.
    #[derive(Clone)]
    struct CallerAccess {
        credentials: Arc<crate::kernel::Credentials>,
        cwd: String,
        root: Option<String>,
    }

    fn authority_of(dispatcher: &SyscallDispatcher) -> CallerAccess {
        let context = dispatcher.capture_one_task_context().unwrap();
        let fs = context.resources().fs_context();
        CallerAccess {
            credentials: context.resources().credentials(),
            cwd: fs.cwd(),
            root: fs.chroot_root(),
        }
    }

    impl CallerAccess {
        fn in_cwd(&self, cwd: &str) -> Self {
            Self {
                cwd: cwd.to_owned(),
                ..self.clone()
            }
        }

        /// The same caller as an unprivileged user whose every uid and gid
        /// is `id`.
        fn as_user(&self, dispatcher: &SyscallDispatcher, id: u32) -> Self {
            let (uid, gid) = (carrick_abi::NsUid::new(id), carrick_abi::NsGid::new(id));
            let credentials_id = dispatcher
                .kernel_binding
                .read()
                .kernel()
                .object_ids()
                .credentials_id()
                .unwrap();
            Self {
                credentials: Arc::new(crate::kernel::Credentials::from_values(
                    crate::kernel::CredentialsValues {
                        id: credentials_id,
                        ruid: uid,
                        euid: uid,
                        suid: uid,
                        rgid: gid,
                        egid: gid,
                        sgid: gid,
                        fsuid: uid,
                        fsgid: gid,
                        umask: 0o022,
                    },
                )),
                ..self.clone()
            }
        }

        /// The record as the ring stages it: a path record leads its input
        /// with the caller's encoded access context.
        fn stamp(&self, bytes: &mut Vec<u8>) {
            use carrick_personality_linux::identity::{
                LinuxCapabilitySet, TaskCredentials, TaskGid, TaskUid,
            };
            use carrick_personality_linux::task_fs::{TaskFs, TaskPath};
            // The ring row these host credentials describe, encoded and
            // stamped by the production ring helpers.
            let c = &self.credentials;
            let mut row = TaskCredentials::ROOT;
            row.ruid = TaskUid::new(c.ruid.0);
            row.euid = TaskUid::new(c.euid.0);
            row.suid = TaskUid::new(c.suid.0);
            row.fsuid = TaskUid::new(c.fsuid.0);
            row.rgid = TaskGid::new(c.rgid.0);
            row.egid = TaskGid::new(c.egid.0);
            row.sgid = TaskGid::new(c.sgid.0);
            row.fsgid = TaskGid::new(c.fsgid.0);
            if let Some(groups) = c.supplementary_groups_override() {
                row.groups = groups.iter().map(|group| TaskGid::new(group.0)).collect();
                row.groups_installed = true;
            }
            if !row.fsuid.is_root() {
                row.cap_effective = LinuxCapabilitySet::empty();
            }
            let fs = TaskFs {
                cwd: TaskPath::new(self.cwd.as_bytes()).unwrap(),
                root: self
                    .root
                    .as_deref()
                    .map(|root| TaskPath::new(root.as_bytes()).unwrap()),
            };
            let mut access = Vec::new();
            fs.encode_access(&row, c.umask, &mut access).unwrap();
            *bytes =
                carrick_personality_linux::native_host_file::stamp_access_context(bytes, &access)
                    .unwrap()
                    .into_vec();
        }
    }

    fn record(
        table: [u64; 3],
        op: HostFileOp,
        fd: i32,
        args: [u64; 4],
        input: &[u8],
        output: usize,
    ) -> Vec<u8> {
        let mut bytes = vec![0u8; host_file::record_len(input.len(), output).unwrap()];
        host_file::encode(
            &mut bytes,
            HostFileHeader {
                op,
                table,
                fd,
                flags: 0,
                args,
            },
            input,
            output,
        )
        .unwrap();
        bytes
    }

    impl Fixture {
        fn serve(
            &self,
            authority: Option<&CallerAccess>,
            bytes: &mut Vec<u8>,
        ) -> Result<(), NativeHostFileRefusal> {
            if let Some(authority) = authority {
                authority.stamp(bytes);
            }
            self.dispatcher
                .serve_native_host_file_in(&self.owner, bytes, None)
                .map(|_| ())
        }
        fn result(&self, authority: Option<&CallerAccess>, mut bytes: Vec<u8>) -> (i64, Vec<u8>) {
            self.serve(authority, &mut bytes).unwrap();
            let reply = host_file::reply(&bytes).unwrap();
            (reply.result, reply.output.to_vec())
        }
    }

    /// #231, director ruling D2: a native socket call runs under its own
    /// caller's identity, which its ring stamps in the record. A record
    /// without one is refused (the ring's counted ENOSYS), never run under
    /// the run root's identity. Red before the caller stamp: the carrier ran
    /// it as the run root and created the socket.
    #[test]
    fn an_unstamped_native_socket_call_is_refused_never_run_as_the_root() {
        let fixture = fixture();
        let socket = host_file::NetCall::encode(
            carrick_abi::syscall::nr::SOCKET.raw(),
            [2, 2, 0, 0, 0, 0],
            &[],
            &[],
        )
        .unwrap();
        let mut unstamped = record(
            fixture.table,
            HostFileOp::NetSyscall,
            -1,
            [0; 4],
            &socket,
            0,
        );
        assert_eq!(
            fixture.serve(None, &mut unstamped),
            Err(NativeHostFileRefusal),
            "an unstamped socket call never runs as the run root"
        );

        // The run root holds CAP_NET_RAW; a stamped caller without it is
        // refused a raw socket before any host object exists.
        let root = fixture.dispatcher.capture_one_task_context().unwrap();
        assert_ne!(root.task().caps().effective & (1 << 13), 0);
        let caller = |cap_effective: u64| {
            let mut input = host_file::NetCaller {
                task: root.task().key(),
                ns_pid: std::num::NonZeroU32::new(7).unwrap(),
                ids: host_file::AccessIds {
                    ruid: 1000,
                    euid: 1000,
                    suid: 1000,
                    fsuid: 1000,
                    rgid: 1000,
                    egid: 1000,
                    sgid: 1000,
                    fsgid: 1000,
                },
                cap_effective,
            }
            .encode()
            .to_vec();
            input.extend_from_slice(
                &host_file::NetCall::encode(
                    carrick_abi::syscall::nr::SOCKET.raw(),
                    [2, 3, 1, 0, 0, 0],
                    &[],
                    &[],
                )
                .unwrap(),
            );
            record(fixture.table, HostFileOp::NetSyscall, -1, [0; 4], &input, 0)
        };
        assert_eq!(
            fixture.result(None, caller(0)).0,
            carrick_abi::LINUX_EPERM.guest_retval()
        );
    }

    /// #2414 review P0-1: a native datagram send is one transfer. A record
    /// carries the call's whole length and stages at most one record's range
    /// of it, which every inet datagram fits: the carrier sends a 65000-byte
    /// UDP datagram whole, and answers a 100000-byte one EMSGSIZE before it
    /// transmits anything, as Linux does (the Docker oracle: EMSGSIZE, 90).
    /// Each reply leads with the socket's facts for the ring's transfer
    /// continuation. Red before the fix: the ring clipped the call to the
    /// record's range, and the carrier sent that prefix as a datagram.
    #[test]
    fn a_native_datagram_send_is_one_transfer_or_emsgsize() {
        let fixture = fixture();
        let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        peer.set_nonblocking(true).unwrap();
        let port = peer.local_addr().unwrap().port();
        let root = fixture.dispatcher.capture_one_task_context().unwrap();
        let stamped = |fd: i32, call: Vec<u8>| {
            let mut input = host_file::NetCaller {
                task: root.task().key(),
                ns_pid: std::num::NonZeroU32::new(7).unwrap(),
                ids: host_file::AccessIds {
                    ruid: 1000,
                    euid: 1000,
                    suid: 1000,
                    fsuid: 1000,
                    rgid: 1000,
                    egid: 1000,
                    sgid: 1000,
                    fsgid: 1000,
                },
                cap_effective: 0,
            }
            .encode()
            .to_vec();
            input.extend_from_slice(&call);
            let segments = host_file::NetCall::decode(&call).unwrap();
            let output = host_file::NetCall::output_capacity(segments.segments());
            record(
                fixture.table,
                HostFileOp::NetSyscall,
                fd,
                [0; 4],
                &input,
                output,
            )
        };
        let socket = host_file::NetCall::encode(
            carrick_abi::syscall::nr::SOCKET.raw(),
            [2, 2, 0, 0, 0, 0],
            &[],
            &[],
        )
        .unwrap();
        let (fd, _) = fixture.result(None, stamped(-1, socket));
        assert!(fd >= 0, "a UDP socket: {fd}");
        let mut address = [0u8; 16];
        address[..2].copy_from_slice(&2u16.to_le_bytes());
        address[2..4].copy_from_slice(&port.to_be_bytes());
        address[4..8].copy_from_slice(&[127, 0, 0, 1]);
        let send = |len: usize| {
            let staged = len.min(host_file::NET_TRANSFER_MAX_BYTES);
            let data = vec![0x41u8; staged];
            let segments = [
                host_file::NetSegment {
                    address: 0x10_0000,
                    len: staged as u32,
                    input: true,
                    output: false,
                },
                host_file::NetSegment {
                    address: 0x20_0000,
                    len: 16,
                    input: true,
                    output: false,
                },
            ];
            let call = host_file::NetCall::encode(
                carrick_abi::syscall::nr::SENDTO.raw(),
                [fd as u64, 0x10_0000, len as u64, 0, 0x20_0000, 16],
                &segments,
                &[&data, &address],
            )
            .unwrap();
            let (result, output) = fixture.result(None, stamped(fd as i32, call.clone()));
            let decoded = host_file::NetCall::decode(&call).unwrap();
            let facts = (result >= 0).then(|| {
                host_file::NetCall::decode_written(decoded.segments(), &output)
                    .unwrap()
                    .0
            });
            (result, facts)
        };
        let mut datagram = vec![0u8; 70_000];
        assert_eq!(
            send(100_000),
            (carrick_abi::LINUX_EMSGSIZE.guest_retval(), None),
            "a datagram larger than any record is EMSGSIZE"
        );
        assert_eq!(
            peer.recv(&mut datagram).map_err(|error| error.kind()),
            Err(std::io::ErrorKind::WouldBlock),
            "and transmits nothing"
        );
        assert_eq!(
            send(65_000),
            (
                65_000,
                Some(host_file::NetTransferFacts {
                    stream: false,
                    blocking: true,
                })
            )
        );
        peer.set_nonblocking(false).unwrap();
        peer.set_read_timeout(Some(std::time::Duration::from_secs(10)))
            .unwrap();
        assert_eq!(
            peer.recv(&mut datagram).map_err(|error| error.kind()),
            Ok(65_000),
            "the datagram arrives whole"
        );
    }

    /// #2955: a native socket's final release deletes each of its zone-epoll
    /// registrations under that epoll's object lock. A ring section on the
    /// epoll that was cut off when its vCPU stopped keeps the lock for ever:
    /// the release must leave the registration and return. Production entries
    /// throughout: the native child's `socket` and `EPOLL_CTL_ADD` records,
    /// the ring's close, the carrier's release.
    #[test]
    fn serial_final_socket_release_leaves_an_epoll_lock_a_stopped_vcpu_holds() {
        // The region keeps the frozen lock: its teardown, and the reactor's,
        // stay out of the test (a red run's unwind would block on them).
        let fixture = std::mem::ManuallyDrop::new(fixture());
        // The run's carrier reactor, which serves native socket epolls.
        let kernel = Arc::clone(fixture.dispatcher.kernel_binding.read().kernel());
        let service =
            std::mem::ManuallyDrop::new(crate::kernel::continuation::CarrierWaitService::new(
                Arc::new(crate::kernel::Scheduler::new(kernel)),
            ));
        service.serve_host_readiness();
        let root = fixture.dispatcher.capture_one_task_context().unwrap();
        let mut input = host_file::NetCaller {
            task: root.task().key(),
            ns_pid: std::num::NonZeroU32::new(7).unwrap(),
            ids: host_file::AccessIds {
                ruid: 0,
                euid: 0,
                suid: 0,
                fsuid: 0,
                rgid: 0,
                egid: 0,
                sgid: 0,
                fsgid: 0,
            },
            cap_effective: 0,
        }
        .encode()
        .to_vec();
        let socket = host_file::NetCall::encode(
            carrick_abi::syscall::nr::SOCKET.raw(),
            [2, 2, 0, 0, 0, 0],
            &[],
            &[],
        )
        .unwrap();
        input.extend_from_slice(&socket);
        let output = host_file::NetCall::output_capacity(
            host_file::NetCall::decode(&socket).unwrap().segments(),
        );
        let (sock, _) = fixture.result(
            None,
            record(
                fixture.table,
                HostFileOp::NetSyscall,
                -1,
                [0; 4],
                &input,
                output,
            ),
        );
        assert!(sock >= 0, "a native UDP socket: {sock}");
        // The ring's `epoll_create1`: a zone epoll record and its descriptor.
        let region = fixture.owner.region();
        let epoll = region.create_epoll(&crate::el1_zone::HostLockWait).unwrap();
        region
            .ensure_table_capacity(fixture.ring_fd(), 64, &crate::el1_zone::HostLockWait)
            .unwrap();
        let epfd = region
            .fd(crate::el1_zone::HostLockWait)
            .open(
                fixture.ring_fd(),
                fd::Fd(0),
                fd::Description::new(
                    carrick_el1_abi::ipc::IpcBacking::Epoll { object: epoll }.encode(),
                    fd::AccessMode::ReadWrite,
                    fd::StatusFlags::default(),
                ),
                false,
            )
            .unwrap();
        // `EPOLL_CTL_ADD` of the socket, as the ring forwards it.
        let mut ctl = vec![0u8; host_file::record_len(0, 0).unwrap()];
        host_file::encode(
            &mut ctl,
            HostFileHeader {
                op: HostFileOp::EpollSocketCtl,
                table: fixture.table,
                fd: epfd.0,
                flags: carrick_el1_abi::ipc::epoll::events::IN,
                args: [carrick_abi::LINUX_EPOLL_CTL_ADD, sock as u64, 0x5eed, 0],
            },
            &[],
            0,
        )
        .unwrap();
        assert_eq!(
            fixture.result(None, ctl).0,
            0,
            "EPOLL_CTL_ADD of the socket"
        );
        assert!(fixture.owner.existing_native_socket_epolls().is_some());
        // The frozen holder: the epoll's object lock is taken and never
        // released, as by a vCPU stopped inside the ring's epoll section.
        std::mem::forget(
            region
                .for_el1_slot(1)
                .lock(epoll, &crate::el1_zone::HostLockWait)
                .unwrap(),
        );
        // ExecutorPool::shutdown after joining every worker.
        fixture.owner.region().stop_guest();
        let owner = Arc::clone(&fixture.owner);
        let table = fixture.ring_fd();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            // The ring's close of the socket's last descriptor, then the
            // carrier's release of its backing: the host resource's last
            // reference drops here.
            let released = owner
                .region()
                .fd(crate::el1_zone::HostLockWait)
                .close(table, fd::Fd(sock as i32))
                .unwrap()
                .expect("the socket's last descriptor");
            owner.release(released.backing).unwrap();
            done_tx.send(()).unwrap();
        });
        // The bound only reports a spinning release; one that leaves the
        // registration answers at once.
        assert!(
            done_rx
                .recv_timeout(std::time::Duration::from_secs(10))
                .is_ok(),
            "the final socket release spins on an epoll lock a stopped vCPU holds"
        );
    }

    /// #2414, director ruling Q3: `read(2)`, `write(2)` and `fstat(2)` of a
    /// native socket reach the carrier as Read/Write/Fstat records, which
    /// carry no caller. Their handlers run under an identity that is never
    /// root and holds no capability, even though the run root they borrow
    /// resources from is root with every capability: each identity read in
    /// the handler's scope answers the overflow ids, pid 0 and an empty
    /// capability set.
    #[test]
    fn a_native_socket_read_write_and_fstat_run_as_no_one_never_the_root() {
        let fixture = fixture();
        let root = fixture.dispatcher.capture_one_task_context().unwrap();
        assert_eq!(fixture.dispatcher.cred_snapshot().euid.raw(), 0);
        assert_ne!(root.task().caps().effective & (1 << 13), 0);
        let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        peer.set_read_timeout(Some(std::time::Duration::from_secs(10)))
            .unwrap();
        let port = peer.local_addr().unwrap().port();
        let stamped = |fd: i32, call: Vec<u8>| {
            let mut input = host_file::NetCaller {
                task: root.task().key(),
                ns_pid: std::num::NonZeroU32::new(7).unwrap(),
                ids: host_file::AccessIds {
                    ruid: 1000,
                    euid: 1000,
                    suid: 1000,
                    fsuid: 1000,
                    rgid: 1000,
                    egid: 1000,
                    sgid: 1000,
                    fsgid: 1000,
                },
                cap_effective: 0,
            }
            .encode()
            .to_vec();
            input.extend_from_slice(&call);
            let segments = host_file::NetCall::decode(&call).unwrap();
            let output = host_file::NetCall::output_capacity(segments.segments());
            record(
                fixture.table,
                HostFileOp::NetSyscall,
                fd,
                [0; 4],
                &input,
                output,
            )
        };
        let socket = host_file::NetCall::encode(
            carrick_abi::syscall::nr::SOCKET.raw(),
            [2, 2, 0, 0, 0, 0],
            &[],
            &[],
        )
        .unwrap();
        let (fd, _) = fixture.result(None, stamped(-1, socket));
        assert!(fd >= 0, "a UDP socket: {fd}");
        let mut address = [0u8; 16];
        address[..2].copy_from_slice(&2u16.to_le_bytes());
        address[2..4].copy_from_slice(&port.to_be_bytes());
        address[4..8].copy_from_slice(&[127, 0, 0, 1]);
        let connect = host_file::NetCall::encode(
            carrick_abi::syscall::nr::CONNECT.raw(),
            [fd as u64, 0x20_0000, 16, 0, 0, 0],
            &[host_file::NetSegment {
                address: 0x20_0000,
                len: 16,
                input: true,
                output: false,
            }],
            &[&address],
        )
        .unwrap();
        assert_eq!(fixture.result(None, stamped(fd as i32, connect)).0, 0);
        let stamped_calls = super::super::net::native::observed_caller::take();
        assert!(
            !stamped_calls.is_empty() && stamped_calls.iter().all(|seen| seen.euid == 1000),
            "the stamped calls ran as their caller: {stamped_calls:?}"
        );

        let fd = fd as i32;
        let write = record(fixture.table, HostFileOp::Write, fd, [0; 4], b"ping", 0);
        assert_eq!(fixture.result(None, write).0, 4);
        let mut datagram = [0u8; 16];
        let (len, from) = peer.recv_from(&mut datagram).unwrap();
        assert_eq!(&datagram[..len], b"ping");
        peer.send_to(b"pong", from).unwrap();
        let read = record(fixture.table, HostFileOp::Read, fd, [0; 4], &[], 16);
        assert_eq!(fixture.result(None, read), (4, b"pong".to_vec()));
        let fstat = record(
            fixture.table,
            HostFileOp::Fstat,
            fd,
            [0; 4],
            &[],
            carrick_personality_linux::native_host_file::LINUX_STAT_BYTES,
        );
        assert_eq!(fixture.result(None, fstat).0, 0);

        const OVERFLOW: u32 = 65_534;
        let no_one = super::super::net::native::observed_caller::Seen {
            pid: 0,
            ruid: OVERFLOW,
            euid: OVERFLOW,
            suid: OVERFLOW,
            fsuid: OVERFLOW,
            egid: OVERFLOW,
            capabilities: 0,
        };
        assert_eq!(
            super::super::net::native::observed_caller::take(),
            [no_one; 3],
            "write, read and fstat each ran as no one, never the root"
        );
        // Outside the calls the run root is still root with its capabilities.
        assert_eq!(fixture.dispatcher.cred_snapshot().euid.raw(), 0);
        assert!(super::super::creds::has_effective_capability(&root, 13));
    }

    /// #2418: a native child's resolver message calls, end to end through
    /// the shared ring staging, the carrier's socket handlers and the ring's
    /// completion: glibc's `sendmmsg` of an A and an AAAA query on a
    /// connected UDP socket (each message's `msg_len` written back), then
    /// `recvmsg` of each answer with its source address (`msg_namelen`
    /// written back) and `recvmmsg` of one, against a loopback name server.
    /// Results are the Docker oracle's for the same calls. Red before: the
    /// staging declined every message call (a counted ENOSYS).
    #[test]
    fn a_native_childs_resolver_messages_cross_as_linux() {
        use carrick_personality_linux::native_host_file::{
            DescriptionAccess, HostFileCall, HostFileStage, HostFileUser, NativeDescriptor,
            NativeNamespace, SocketCall,
        };
        /// The test's own memory as the caller's user memory.
        struct Own;
        impl HostFileUser for Own {
            fn copy_in(&mut self, dst: &mut [u8], src: u64) -> bool {
                // SAFETY: every staged address names a live test buffer.
                unsafe {
                    std::ptr::copy_nonoverlapping(src as *const u8, dst.as_mut_ptr(), dst.len())
                };
                true
            }
            fn writable(&mut self, _dst: u64, len: usize) -> usize {
                len
            }
        }
        let fixture = fixture();
        let root = fixture.dispatcher.capture_one_task_context().unwrap();
        let caller = host_file::NetCaller {
            task: root.task().key(),
            ns_pid: std::num::NonZeroU32::new(7).unwrap(),
            ids: host_file::AccessIds {
                ruid: 0,
                euid: 0,
                suid: 0,
                fsuid: 0,
                rgid: 0,
                egid: 0,
                sgid: 0,
                fsgid: 0,
            },
            cap_effective: 0,
        };
        // Stage `nr(args)` as the ring does, serve it, and complete it into
        // the test's memory.
        use carrick_personality_linux::crossing::nr;
        let call = |nr, args: [u64; 6]| -> i64 {
            let socket = SocketCall::decode(nr, &args).unwrap();
            let staged = carrick_personality_linux::native_host_file::stage(
                HostFileCall::Socket(socket),
                &mut NativeNamespace {
                    table: fixture.table,
                    resolve: &mut |_| {
                        Some(NativeDescriptor::HostBacked {
                            access: DescriptionAccess::ReadWrite,
                        })
                    },
                    releases: &mut |_| 0,
                },
                &mut Own,
            );
            let Some(HostFileStage::Request { record, output, .. }) = staged else {
                panic!("{nr:?} crosses to the host network: {staged:?}");
            };
            let mut record =
                carrick_personality_linux::native_host_file::stamp_net_caller(&record, &caller)
                    .unwrap()
                    .into_vec();
            fixture.serve(None, &mut record).unwrap();
            carrick_personality_linux::native_host_file::completion(&record, output)
                .deliver(&mut |address, bytes| {
                    // SAFETY: the staged output ranges are live test buffers.
                    unsafe {
                        std::ptr::copy_nonoverlapping(
                            bytes.as_ptr(),
                            address as *mut u8,
                            bytes.len(),
                        )
                    };
                    true
                })
                .raw()
        };
        let address = |bytes: &[u8]| bytes.as_ptr() as u64;
        let word = |value: u64| value.to_le_bytes();
        let iovec = |base: &[u8], len: usize| [word(address(base)), word(len as u64)].concat();

        // A loopback name server answering each query with "R" and the
        // query, then telling the test both answers are queued.
        let server = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        server
            .set_read_timeout(Some(std::time::Duration::from_secs(10)))
            .unwrap();
        let port = server.local_addr().unwrap().port();
        let (answered, queued) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for _ in 0..3 {
                let mut query = [0u8; 64];
                let (len, from) = server.recv_from(&mut query).unwrap();
                server
                    .send_to(&[b"R".as_slice(), &query[..len]].concat(), from)
                    .unwrap();
                answered.send(()).unwrap();
            }
        });
        let fd = call(nr::SOCKET, [2, 2, 0, 0, 0, 0]);
        assert!(fd >= 0, "a UDP socket: {fd}");
        let mut server_address = [0u8; 16];
        server_address[..2].copy_from_slice(&2u16.to_le_bytes());
        server_address[2..4].copy_from_slice(&port.to_be_bytes());
        server_address[4..8].copy_from_slice(&[127, 0, 0, 1]);
        let args = [fd as u64, address(&server_address), 16, 0, 0, 0];
        assert_eq!(call(nr::CONNECT, args), 0);

        // sendmmsg(fd, msgs, 2, MSG_NOSIGNAL): 2, and each msg_len.
        let (a, aaaa) = (b"A-query".to_vec(), b"AAAA-query".to_vec());
        let iovecs = [iovec(&a, a.len()), iovec(&aaaa, aaaa.len())];
        let mut msgs = vec![0u8; 128];
        for (index, iov) in iovecs.iter().enumerate() {
            let header = &mut msgs[index * 64..];
            header[16..24].copy_from_slice(&word(address(iov)));
            header[24..32].copy_from_slice(&word(1));
        }
        assert_eq!(
            call(nr::SENDMMSG, [fd as u64, address(&msgs), 2, 0x4000, 0, 0]),
            2
        );
        let msg_len = |header: &[u8]| u32::from_le_bytes(header[56..60].try_into().unwrap());
        assert_eq!((msg_len(&msgs[..64]), msg_len(&msgs[64..])), (7, 10));
        queued.recv().unwrap();
        queued.recv().unwrap();

        // recvmsg(fd, &msg, 0) of each answer, with its source address.
        let buffer = vec![0u8; 64];
        let name = vec![0u8; 28];
        let iov = iovec(&buffer, buffer.len());
        let mut msg = vec![0u8; 56];
        msg[..8].copy_from_slice(&word(address(&name)));
        msg[16..24].copy_from_slice(&word(address(&iov)));
        msg[24..32].copy_from_slice(&word(1));
        for answer in [b"RA-query".as_slice(), b"RAAAA-query"] {
            msg[8..12].copy_from_slice(&28u32.to_le_bytes());
            assert_eq!(
                call(nr::RECVMSG, [fd as u64, address(&msg), 0, 0, 0, 0]),
                answer.len() as i64
            );
            assert_eq!(&buffer[..answer.len()], answer);
            assert_eq!(u32::from_le_bytes(msg[8..12].try_into().unwrap()), 16);
            assert_eq!(name[..8], server_address[..8], "the name server answered");
        }

        // sendmsg of one more query, then recvmmsg(fd, msgs, 1, 0, NULL).
        assert_eq!(
            call(nr::SENDMSG, [fd as u64, address(&msgs), 0x4000, 0, 0, 0]),
            7
        );
        queued.recv().unwrap();
        let mut batch = vec![0u8; 64];
        batch[16..24].copy_from_slice(&word(address(&iov)));
        batch[24..32].copy_from_slice(&word(1));
        assert_eq!(
            call(nr::RECVMMSG, [fd as u64, address(&batch), 1, 0, 0, 0]),
            1
        );
        assert_eq!(msg_len(&batch), 8);
        assert_eq!(&buffer[..8], b"RA-query");
    }

    /// The test's own memory as a native member's user memory (#2418).
    struct OwnUserMemory;
    impl carrick_personality_linux::native_host_file::HostFileUser for OwnUserMemory {
        fn copy_in(&mut self, dst: &mut [u8], src: u64) -> bool {
            // SAFETY: every staged address names a live test buffer.
            unsafe { std::ptr::copy_nonoverlapping(src as *const u8, dst.as_mut_ptr(), dst.len()) };
            true
        }
        fn writable(&mut self, _dst: u64, len: usize) -> usize {
            len
        }
    }

    /// A native member's staged socket call: its stamped record and output.
    struct StagedNetCall {
        record: Vec<u8>,
        output: Option<carrick_personality_linux::native_host_file::HostFileOutput>,
    }

    impl Fixture {
        /// Stage `nr(args)` through the shared ring staging over the test's
        /// own memory and stamp its caller, as the ring's service does.
        /// `None`: the stage refused it (a counted ENOSYS).
        fn net_staged(
            &self,
            nr: carrick_abi::CanonicalNr,
            args: [u64; 6],
        ) -> Option<StagedNetCall> {
            use carrick_personality_linux::native_host_file::{
                DescriptionAccess, HostFileCall, HostFileStage, NativeDescriptor, NativeNamespace,
                SocketCall,
            };
            let root = self.dispatcher.capture_one_task_context().unwrap();
            let caller = host_file::NetCaller {
                task: root.task().key(),
                ns_pid: std::num::NonZeroU32::new(7).unwrap(),
                ids: host_file::AccessIds {
                    ruid: 0,
                    euid: 0,
                    suid: 0,
                    fsuid: 0,
                    rgid: 0,
                    egid: 0,
                    sgid: 0,
                    fsgid: 0,
                },
                cap_effective: 0,
            };
            let socket = SocketCall::decode(nr, &args).unwrap();
            match carrick_personality_linux::native_host_file::stage(
                HostFileCall::Socket(socket),
                &mut NativeNamespace {
                    table: self.table,
                    resolve: &mut |_| {
                        Some(NativeDescriptor::HostBacked {
                            access: DescriptionAccess::ReadWrite,
                        })
                    },
                    releases: &mut |_| 0,
                },
                &mut OwnUserMemory,
            ) {
                None => None,
                Some(HostFileStage::Request { record, output, .. }) => Some(StagedNetCall {
                    record: carrick_personality_linux::native_host_file::stamp_net_caller(
                        &record, &caller,
                    )
                    .unwrap()
                    .into_vec(),
                    output,
                }),
                Some(other) => panic!("{nr:?} crosses or is refused: {other:?}"),
            }
        }

        /// Serve a staged call in the carrier and complete it into the
        /// test's own memory: its result, ENOSYS when refused.
        fn net_served(&self, mut staged: StagedNetCall) -> i64 {
            if self.serve(None, &mut staged.record).is_err() {
                return carrick_abi::LINUX_ENOSYS.guest_retval();
            }
            carrick_personality_linux::native_host_file::completion(&staged.record, staged.output)
                .deliver(&mut |address, bytes| {
                    // SAFETY: the staged output ranges are live test buffers.
                    unsafe {
                        std::ptr::copy_nonoverlapping(
                            bytes.as_ptr(),
                            address as *mut u8,
                            bytes.len(),
                        )
                    };
                    true
                })
                .raw()
        }

        fn net_call(&self, nr: carrick_abi::CanonicalNr, args: [u64; 6]) -> i64 {
            match self.net_staged(nr, args) {
                Some(staged) => self.net_served(staged),
                None => carrick_abi::LINUX_ENOSYS.guest_retval(),
            }
        }

        /// A `type` inet socket connected to `server` (`0x800` in `type`
        /// is `SOCK_NONBLOCK`).
        fn net_connected(&self, type_: u64, server: std::net::SocketAddr) -> u64 {
            use carrick_personality_linux::crossing::nr;
            let fd = self.net_call(nr::SOCKET, [2, type_, 0, 0, 0, 0]);
            assert!(fd >= 0, "socket: {fd}");
            let mut address = [0u8; 16];
            address[..2].copy_from_slice(&2u16.to_le_bytes());
            address[2..4].copy_from_slice(&server.port().to_be_bytes());
            address[4..8].copy_from_slice(&[127, 0, 0, 1]);
            let args = [fd as u64, address.as_ptr() as u64, 16, 0, 0, 0];
            assert_eq!(self.net_call(nr::CONNECT, args), 0);
            fd as u64
        }
    }

    /// A loopback datagram server that answers each datagram with `R` and
    /// its payload, then reports it answered.
    fn answering_server(answers: usize) -> (std::net::SocketAddr, std::sync::mpsc::Receiver<()>) {
        let server = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        server
            .set_read_timeout(Some(std::time::Duration::from_secs(10)))
            .unwrap();
        let address = server.local_addr().unwrap();
        let (answered, queued) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for _ in 0..answers {
                let mut query = [0u8; 64];
                let (len, from) = server.recv_from(&mut query).unwrap();
                server
                    .send_to(&[b"R".as_slice(), &query[..len]].concat(), from)
                    .unwrap();
                answered.send(()).unwrap();
            }
        });
        (address, queued)
    }

    /// A Linux `struct mmsghdr` naming one iovec.
    fn one_iovec_header(name: &[u8], iov: &[u8]) -> Vec<u8> {
        let mut header = vec![0u8; 64];
        if !name.is_empty() {
            header[..8].copy_from_slice(&(name.as_ptr() as u64).to_le_bytes());
            header[8..12].copy_from_slice(&(name.len() as u32).to_le_bytes());
        }
        header[16..24].copy_from_slice(&(iov.as_ptr() as u64).to_le_bytes());
        header[24..32].copy_from_slice(&1u64.to_le_bytes());
        header
    }

    fn iovec_of(buffer: &[u8]) -> Vec<u8> {
        [
            (buffer.as_ptr() as u64).to_le_bytes(),
            (buffer.len() as u64).to_le_bytes(),
        ]
        .concat()
    }

    /// #2418 review P0-5: a native member's `recvmsg` writes back into its
    /// header only what Linux writes (`msg_namelen`, `msg_controllen`,
    /// `msg_flags`). Bytes of the header the caller changes while the call
    /// is in flight (another thread's store to `msg_control` or the
    /// padding) keep the caller's value. Red before: completion copied the
    /// whole span from `msg_namelen` to `msg_flags` back from the snapshot
    /// staging took.
    #[test]
    fn a_native_message_receive_writes_back_only_the_header_fields_linux_writes() {
        use carrick_personality_linux::crossing::nr;
        let fixture = fixture();
        let (server, queued) = answering_server(1);
        let fd = fixture.net_connected(2, server);
        let query = b"q";
        let args = [fd, query.as_ptr() as u64, 1, 0, 0, 0];
        assert_eq!(fixture.net_call(nr::SENDTO, args), 1);
        queued.recv().unwrap();

        let buffer = vec![0u8; 32];
        let name = vec![0u8; 28];
        let iov = iovec_of(&buffer);
        let mut msg = one_iovec_header(&name, &iov);
        let staged = fixture
            .net_staged(nr::RECVMSG, [fd, msg.as_ptr() as u64, 0, 0, 0, 0])
            .expect("a recvmsg crosses");
        // The caller's stores while the call is in flight.
        msg[12..16].copy_from_slice(b"pad!");
        msg[32..40].copy_from_slice(&0x5eed_u64.to_le_bytes());
        msg[52..56].copy_from_slice(b"pad?");
        assert_eq!(fixture.net_served(staged), 2);
        assert_eq!(&buffer[..2], b"Rq");
        assert_eq!(u32::from_le_bytes(msg[8..12].try_into().unwrap()), 16);
        assert_eq!(&msg[12..16], b"pad!");
        assert_eq!(&msg[32..40], &0x5eed_u64.to_le_bytes());
        assert_eq!(&msg[52..56], b"pad?");
    }

    /// #2418 review P0-4: Linux's blocking `recvmmsg` of more than one
    /// message waits for every one unless `MSG_WAITFORONE` is set; the
    /// venue has no continuation to wait for the rest, so it refuses that
    /// call (a counted ENOSYS) and serves the `MSG_WAITFORONE` one, which
    /// waits for the first only. Red before: the blocking call returned
    /// what was queued.
    #[test]
    fn a_native_blocking_recvmmsg_waits_for_one_only_with_msg_waitforone() {
        use carrick_personality_linux::crossing::nr;
        let fixture = fixture();
        let (server, queued) = answering_server(2);
        let fd = fixture.net_connected(2, server);
        for query in [b"a", b"b"] {
            let args = [fd, query.as_ptr() as u64, 1, 0, 0, 0];
            assert_eq!(fixture.net_call(nr::SENDTO, args), 1);
            queued.recv().unwrap();
        }
        let buffers = [vec![0u8; 32], vec![0u8; 32]];
        let iovs = [iovec_of(&buffers[0]), iovec_of(&buffers[1])];
        let msgs = [
            one_iovec_header(&[], &iovs[0]),
            one_iovec_header(&[], &iovs[1]),
        ]
        .concat();
        let call =
            |flags| fixture.net_call(nr::RECVMMSG, [fd, msgs.as_ptr() as u64, 2, flags, 0, 0]);
        assert_eq!(call(0), carrick_abi::LINUX_ENOSYS.guest_retval());
        assert_eq!(call(carrick_abi::LINUX_MSG_WAITFORONE as u64), 2);
        assert_eq!(
            (&buffers[0][..2], &buffers[1][..2]),
            (&b"Ra"[..], &b"Rb"[..])
        );
    }

    /// #2418 review P0-5: the message calls Linux answers whole that one
    /// record cannot: a `sendmsg` larger than one record is EMSGSIZE on a
    /// datagram socket (larger than any datagram) and refused on a stream;
    /// a blocking stream `sendmsg` or `sendmmsg`, a `MSG_WAITALL` stream
    /// `recvmsg`, and a stream `sendmmsg` of more than one message (whose
    /// later EPIPE Linux signals while answering the count) are refused
    /// (counted ENOSYS), never a guess.
    #[test]
    fn native_message_calls_one_record_cannot_answer_are_emsgsize_or_refused() {
        use carrick_personality_linux::crossing::nr;
        let fixture = fixture();
        let enosys = carrick_abi::LINUX_ENOSYS.guest_retval();
        let large = vec![7u8; 70_000];
        let iov = iovec_of(&large);
        let msg = one_iovec_header(&[], &iov);
        let small = vec![7u8; 8];
        let small_iov = iovec_of(&small);
        let msgs = [
            one_iovec_header(&[], &small_iov),
            one_iovec_header(&[], &small_iov),
        ]
        .concat();
        let socket = |type_: u64| {
            let fd = fixture.net_call(nr::SOCKET, [2, type_, 0, 0, 0, 0]);
            assert!(fd >= 0, "socket: {fd}");
            fd as u64
        };
        let udp = socket(2);
        assert_eq!(
            fixture.net_call(nr::SENDMSG, [udp, msg.as_ptr() as u64, 0, 0, 0, 0]),
            carrick_abi::LINUX_EMSGSIZE.guest_retval()
        );
        let tcp = socket(1);
        let nonblocking_tcp = socket(1 | 0x800);
        for (call, args) in [
            (
                nr::SENDMSG,
                [nonblocking_tcp, msg.as_ptr() as u64, 0, 0, 0, 0],
            ),
            (nr::SENDMSG, [tcp, msgs.as_ptr() as u64, 0, 0, 0, 0]),
            (nr::SENDMMSG, [tcp, msgs.as_ptr() as u64, 1, 0, 0, 0]),
            (nr::RECVMSG, [tcp, msgs.as_ptr() as u64, 0x100, 0, 0, 0]),
            (
                nr::SENDMMSG,
                [nonblocking_tcp, msgs.as_ptr() as u64, 2, 0, 0, 0],
            ),
        ] {
            assert_eq!(fixture.net_call(call, args), enosys, "{call:?} {args:?}");
        }
    }

    /// #231: inside a native member's network call every identity read
    /// answers the member's stamped caller, never the borrowed root
    /// context's, including scopes nested in the call.
    #[test]
    fn a_native_net_scope_answers_the_callers_identity() {
        let dispatcher = SyscallDispatcher::new();
        let root = dispatcher.capture_one_task_context().unwrap();
        let binding = dispatcher.kernel_binding.read();
        let ids = binding.kernel().object_ids();
        let caller = Arc::new(
            super::super::net::native::NativeNetCaller::for_test(
                &host_file::NetCaller {
                    task: root.task().key(),
                    ns_pid: std::num::NonZeroU32::new(4242).unwrap(),
                    ids: host_file::AccessIds {
                        ruid: 1000,
                        euid: 1001,
                        suid: 1000,
                        fsuid: 1001,
                        rgid: 2000,
                        egid: 2001,
                        sgid: 2000,
                        fsgid: 2001,
                    },
                    cap_effective: 0,
                },
                ids,
            )
            .unwrap(),
        );
        drop(binding);
        let files = root.resources().files();
        let seen = super::super::resources::with_native_net_scope(&root, files, caller, || {
            let outer = (
                dispatcher.identity_pid(),
                dispatcher.cred_snapshot().euid.raw(),
                super::super::creds::has_effective_capability(&root, 13),
            );
            let nested = super::super::resources::with_captured_resources(&root, || {
                (
                    dispatcher.identity_pid(),
                    dispatcher.cred_snapshot().euid.raw(),
                )
            });
            (outer, nested)
        });
        assert_eq!(seen, ((4242, 1001, false), (4242, 1001)));
        // Outside the scope the root answers for itself.
        assert!(super::super::creds::has_effective_capability(&root, 13));
    }

    #[test]
    fn native_stdout_write_reaches_the_runs_stdio_route() {
        let fixture = fixture();
        let bytes = record(
            fixture.table,
            HostFileOp::Write,
            1,
            [0; 4],
            b"bin\nboot\n",
            0,
        );
        assert_eq!(fixture.result(None, bytes).0, 9);
        assert_eq!(fixture.dispatcher.stdout(), b"bin\nboot\n");
    }

    #[repr(align(4096))]
    struct MutationMemory([u8; 16384]);

    impl carrick_el1_linux::file::MemoryValidator for MutationMemory {
        fn readable_bytes(&self, address: u64, len: usize) -> usize {
            let base = self.0.as_ptr().addr() as u64;
            if address < base {
                return 0;
            }
            (base + self.0.len() as u64)
                .saturating_sub(address)
                .min(len as u64) as usize
        }
        fn writable_bytes(&self, address: u64, len: usize) -> usize {
            self.readable_bytes(address, len)
        }
    }

    fn mutation_child(upper: Upper) -> Fixture {
        mutation_child_over(upper, rootfs())
    }

    /// [`mutation_child`] over a caller-built immutable `lower`.
    fn mutation_child_over(upper: Upper, lower: tempfile::TempDir) -> Fixture {
        fork_child_of(writable_fixture_over(upper, lower))
    }

    /// `fixture`'s root forks a native child; the fixture then serves as it.
    fn fork_child_of(mut fixture: Fixture) -> Fixture {
        fixture
            .dispatcher
            .kernel_binding
            .read()
            .kernel()
            .install_ipc_for_test(Arc::clone(&fixture.owner));
        let region = fixture.owner.region();
        let mut storage = region
            .provision_descriptors(256, &crate::el1_zone::HostLockWait)
            .unwrap();
        let child = region
            .fd(crate::el1_zone::HostLockWait)
            .fork(fixture.ring_fd(), &mut storage)
            .unwrap()
            .to_raw();
        fixture.table = [child.authority, child.index, child.generation];
        fixture
    }

    impl Fixture {
        fn child_call(
            &self,
            authority: &CallerAccess,
            ordinal: u64,
            args: [u64; 6],
            inputs: &[(usize, &[u8])],
        ) -> i64 {
            match self.child_served(authority, ordinal, args, inputs) {
                Ok(ChildServed { record, output, .. }) => {
                    carrick_personality_linux::native_host_file::completion(&record, output)
                        .deliver(&mut |_, _| panic!("a mutation has no user output"))
                        .raw()
                }
                Err(result) => result,
            }
        }

        /// A child's chdir-family call, completed as its ring owner does: the
        /// served lookup's directory spelling, or the call's result.
        fn child_chdir(
            &self,
            authority: &CallerAccess,
            ordinal: u64,
            args: [u64; 6],
            inputs: &[(usize, &[u8])],
        ) -> Result<String, i64> {
            let served = self.child_served(authority, ordinal, args, inputs)?;
            assert!(served.chdir, "a chdir-family call stages a chdir lookup");
            carrick_personality_linux::native_host_file::chdir_target(&served.record)
                .map(|target| String::from_utf8(target.as_bytes().to_vec()).unwrap())
                .map_err(|result| result.raw())
        }

        /// [`Self::child_call`] for an x86_64 fork child: the native
        /// register ABI (`native` is the x86_64 syscall number) is decoded
        /// by the production x86 entry decoder before staging.
        fn child_call_x86(
            &self,
            authority: &CallerAccess,
            native: u64,
            args: [u64; 6],
            inputs: &[(usize, &[u8])],
        ) -> i64 {
            match self.child_served_as(authority, ChildDecode::X86(native), args, inputs) {
                Ok(ChildServed { record, output, .. }) => {
                    carrick_personality_linux::native_host_file::completion(&record, output)
                        .deliver(&mut |_, _| panic!("a mutation has no user output"))
                        .raw()
                }
                Err(result) => result,
            }
        }

        /// Decode, stage and serve one call through the production venue,
        /// or the result the ring answers without crossing.
        fn child_served(
            &self,
            authority: &CallerAccess,
            ordinal: u64,
            args: [u64; 6],
            inputs: &[(usize, &[u8])],
        ) -> Result<ChildServed, i64> {
            self.child_served_as(authority, ChildDecode::Canonical(ordinal), args, inputs)
        }

        fn child_served_as(
            &self,
            authority: &CallerAccess,
            decode: ChildDecode,
            mut args: [u64; 6],
            inputs: &[(usize, &[u8])],
        ) -> Result<ChildServed, i64> {
            use carrick_personality_linux::native_host_file::{
                HostFileCall, HostFileStage, NativeNamespace,
            };
            let mut memory = Box::new(MutationMemory([0; 16384]));
            for (page, (argument, bytes)) in inputs.iter().enumerate() {
                let start = page * 4096;
                assert!(bytes.len() < 4096);
                memory.0[start..start + bytes.len()].copy_from_slice(bytes);
                args[*argument] = memory.0[start..].as_ptr().addr() as u64;
            }
            let ordinal = match decode {
                ChildDecode::Canonical(ordinal) => ordinal,
                ChildDecode::X86(native) => {
                    let call = carrick_personality_linux::entry::decode_x86_64(native, args, 0);
                    args = call.args;
                    call.canonical.0
                }
            };
            let Some(call) = HostFileCall::decode(carrick_abi::CanonicalNr::new(ordinal), &args)
            else {
                return Err(-38);
            };
            let tables = carrick_el1_linux::ipc::MapTables(map());
            let venue = carrick_el1_linux::ipc::IpcVenue {
                region: self.owner.region(),
                tables: &tables,
            };
            let mut resolve =
                |number| carrick_el1_linux::ipc::native_descriptor(&venue, self.table, number);
            let mut releases = |_: &mut [host_file::MapSourceReply]| 0;
            let staged = carrick_el1_linux::dispatch::stage_native_host_file(
                call,
                &carrick_el1_abi::CurrentTask::new(),
                &*memory,
                &mut NativeNamespace {
                    table: self.table,
                    resolve: &mut resolve,
                    releases: &mut releases,
                },
            );
            match staged {
                Some(HostFileStage::Request {
                    record,
                    resolves_path,
                    output,
                    chdir,
                    ..
                }) => {
                    let mut record = record.into_vec();
                    if resolves_path {
                        authority.stamp(&mut record);
                    }
                    carrick_personality_linux::native_host_file::stamp_write_file_size_limit::<()>(
                        &mut record,
                        || Ok(UNLIMITED),
                    )
                    .unwrap();
                    match self.dispatcher.serve_native_host_file(&mut record, None) {
                        Ok(_) => Ok(ChildServed {
                            record,
                            output,
                            chdir,
                        }),
                        Err(NativeHostFileRefusal) => Err(-38),
                    }
                }
                Some(HostFileStage::Returned(result)) => Err(result.raw()),
                Some(HostFileStage::Fault { .. }) => Err(-14),
                Some(HostFileStage::InRing) | None => Err(-38),
                other => panic!("unexpected mutation staging: {other:?}"),
            }
        }
    }

    /// How a fork child's call reaches staging: already canonical (the ARM
    /// numbering), or an x86_64 native number through the x86 decoder.
    #[derive(Clone, Copy)]
    enum ChildDecode {
        Canonical(u64),
        X86(u64),
    }

    /// A child's served venue record, before its ring owner completes it.
    struct ChildServed {
        record: Vec<u8>,
        output: Option<carrick_personality_linux::native_host_file::HostFileOutput>,
        chdir: bool,
    }

    #[test]
    fn native_child_mkdir_dispatches_with_its_cwd_umask_and_errno_matrix() {
        for upper in [Upper::Memory, Upper::Host] {
            let fixture = mutation_child(upper);
            let authority = authority_of(&fixture.dispatcher).in_cwd("/tmp");
            let mkdir = |path: &[u8], dirfd| {
                fixture.child_call(&authority, 34, [dirfd, 0, 0o777, 0, 0, 0], &[(1, path)])
            };
            assert_eq!(mkdir(b"child-dir", FDCWD as u64), 0, "{upper:?}");
            let stat = fixture.result(
                Some(&authority),
                record(
                    fixture.table,
                    HostFileOp::Newfstatat,
                    FDCWD,
                    [0; 4],
                    b"child-dir",
                    carrick_personality_linux::native_host_file::LINUX_STAT_BYTES,
                ),
            );
            assert_eq!(stat.0, 0);
            let stat =
                <carrick_abi::LinuxStat as zerocopy::FromBytes>::read_from_bytes(&stat.1).unwrap();
            assert_eq!(stat.st_mode & 0o777, 0o777 & !authority.credentials.umask);
            for (path, dirfd, expected) in [
                (&b"child-dir"[..], FDCWD as u64, -17),
                (&b"missing/dir"[..], FDCWD as u64, -2),
                (&b"/etc/ld.so.cache/dir"[..], FDCWD as u64, -20),
                (&b""[..], FDCWD as u64, -2),
                (&b"."[..], FDCWD as u64, -17),
                (&b"bad-fd"[..], 999, -9),
                (
                    &b"not-dir"[..],
                    1,
                    carrick_abi::LINUX_ENOTDIR.guest_retval(),
                ),
            ] {
                assert_eq!(mkdir(path, dirfd), expected, "{upper:?}: {path:?}");
            }
            assert_eq!(mkdir(&[b'x'; 256], FDCWD as u64), -36);
            assert_eq!(mkdir(b"/tmp/absolute", 999), 0, "absolute ignores dirfd");
            assert!(
                fixture
                    .dispatcher
                    .fs_view()
                    .layered_metadata("/tmp/child-dir")
                    .is_ok(),
                "the parent sees the child's namespace mutation"
            );
        }
    }

    /// #2206: `mkdir -p a/b` in a forked child. coreutils creates `a`, opens
    /// it `O_DIRECTORY|O_NOFOLLOW`, then `fchdir`s into it to create `b`. A
    /// counted ENOSYS from that `fchdir` failed every `mkdir -p` with
    /// "cannot create directory 'a': Function not implemented".
    #[test]
    fn native_child_mkdir_p_fchdirs_into_each_created_directory() {
        const DIRECTORY: u64 = carrick_abi::LINUX_O_RDONLY
            | carrick_abi::LINUX_O_NONBLOCK
            | carrick_abi::LINUX_O_DIRECTORY
            | carrick_abi::LINUX_O_NOFOLLOW;
        const FCHDIR: u64 = 50;
        for upper in [Upper::Memory, Upper::Host] {
            let fixture = mutation_child(upper);
            let tmp = authority_of(&fixture.dispatcher).in_cwd("/tmp");
            let mkdir = |authority: &CallerAccess, path: &[u8]| {
                fixture.child_call(
                    authority,
                    34,
                    [FDCWD as u64, 0, 0o777, 0, 0, 0],
                    &[(1, path)],
                )
            };
            let fchdir = |authority: &CallerAccess, fd: i64| {
                fixture.child_chdir(authority, FCHDIR, [fd as u64, 0, 0, 0, 0, 0], &[])
            };
            assert_eq!(mkdir(&tmp, b"a"), 0, "{upper:?}");
            let a = fixture.venue_open(&tmp, b"a", DIRECTORY, 0);
            assert!(a >= 0, "{upper:?}: open a: {a}");
            assert_eq!(fchdir(&tmp, a), Ok("/tmp/a".to_owned()), "{upper:?}");
            // The ring stores the spelling as the child's cwd; `b` lands
            // inside `a`.
            let inside = tmp.in_cwd("/tmp/a");
            assert_eq!(mkdir(&inside, b"b"), 0, "{upper:?}");
            assert!(
                fixture
                    .dispatcher
                    .fs_view()
                    .layered_metadata("/tmp/a/b")
                    .is_ok(),
                "{upper:?}: the parent sees /tmp/a/b"
            );
            // An O_PATH directory descriptor is a valid fchdir target.
            let path_fd = fixture.venue_open(
                &tmp,
                b"/tmp/a/b",
                carrick_abi::LINUX_O_PATH | carrick_abi::LINUX_O_DIRECTORY,
                0,
            );
            assert!(path_fd >= 0, "{upper:?}: O_PATH open: {path_fd}");
            assert_eq!(fchdir(&tmp, path_fd), Ok("/tmp/a/b".to_owned()));
            // A regular file and the implicit stdio streams are not
            // directories; a closed number is EBADF.
            let file = fixture.venue_open(&tmp, b"plain", CREATE, 0o644);
            assert!(file >= 0, "{upper:?}: create plain: {file}");
            assert_eq!(
                fchdir(&tmp, file),
                Err(carrick_abi::LINUX_ENOTDIR.guest_retval())
            );
            assert_eq!(
                fchdir(&tmp, 1),
                Err(carrick_abi::LINUX_ENOTDIR.guest_retval())
            );
            assert_eq!(
                fchdir(&tmp, 999),
                Err(carrick_abi::LINUX_EBADF.guest_retval())
            );
            assert_eq!(
                fchdir(&tmp, -1),
                Err(carrick_abi::LINUX_EBADF.guest_retval())
            );
            // Search permission is the caller's: root bypasses it, a
            // non-root caller without it is EACCES.
            assert_eq!(
                fixture.child_call(
                    &tmp,
                    34,
                    [FDCWD as u64, 0, 0o600, 0, 0, 0],
                    &[(1, b"sealed")],
                ),
                0
            );
            let sealed = fixture.venue_open(&tmp, b"sealed", DIRECTORY, 0);
            assert!(sealed >= 0, "{upper:?}: open sealed: {sealed}");
            assert_eq!(fchdir(&tmp, sealed), Ok("/tmp/sealed".to_owned()));
            let user = tmp.as_user(&fixture.dispatcher, 4321);
            // The shared lookup re-stats through the host upper; an
            // in-memory upper's directory is not re-checked, exactly as for
            // the host task's own fchdir (followup-2206-fchdir-memory-dac).
            if matches!(upper, Upper::Host) {
                assert_eq!(
                    fchdir(&user, sealed),
                    Err(carrick_abi::LINUX_EACCES.guest_retval())
                );
            }
            assert_eq!(fchdir(&user, a), Ok("/tmp/a".to_owned()), "{upper:?}");
        }
    }

    #[test]
    fn native_child_unlink_and_rmdir_dispatch_with_errno_matrix() {
        for upper in [Upper::Memory, Upper::Host] {
            let fixture = mutation_child(upper);
            let authority = authority_of(&fixture.dispatcher).in_cwd("/tmp");
            assert!(fixture.venue_open(&authority, b"remove-file", CREATE, 0o644) >= 0);
            let unlink = |path: &[u8], flags| {
                fixture.child_call(
                    &authority,
                    35,
                    [FDCWD as u64, 0, flags, 0, 0, 0],
                    &[(1, path)],
                )
            };
            assert_eq!(unlink(b"remove-file", 0), 0, "{upper:?}");
            assert_eq!(unlink(b"remove-file", 0), -2);
            assert_eq!(
                fixture.child_call(
                    &authority,
                    34,
                    [FDCWD as u64, 0, 0o755, 0, 0, 0],
                    &[(1, b"remove-dir")],
                ),
                0,
            );
            assert_eq!(unlink(b"remove-dir", 0), -21);
            assert!(fixture.venue_open(&authority, b"remove-dir/member", CREATE, 0o644) >= 0);
            assert_eq!(unlink(b"remove-dir", 0x200), -39);
            assert_eq!(unlink(b"remove-dir/member", 0x200), -20);
            assert_eq!(unlink(b"remove-dir/member", 0), 0);
            assert_eq!(unlink(b"remove-dir", 0x200), 0);
            assert_eq!(unlink(b".", 0x200), -22);
            assert_eq!(unlink(b"/etc/ld.so.cache", 0), 0, "whiteout a lower file");
            assert_eq!(unlink(b"/etc/ld.so.cache", 0), -2);
            assert_eq!(unlink(b"", 0), -2);
            assert_eq!(unlink(b"missing", 1), -22);
            assert_eq!(unlink(&[b'x'; 256], 0), -36);
            assert_eq!(
                fixture.child_call(&authority, 35, [999, 0, 0, 0, 0, 0], &[(1, b"x")]),
                -9,
            );
        }
    }

    #[test]
    fn native_child_symlink_dispatch_preserves_target_and_errno_matrix() {
        let fixture = mutation_child(Upper::Host);
        let authority = authority_of(&fixture.dispatcher).in_cwd("/tmp");
        let symlink = |target: &[u8], path: &[u8]| {
            fixture.child_call(
                &authority,
                36,
                [0, FDCWD as u64, 0, 0, 0, 0],
                &[(0, target), (2, path)],
            )
        };
        assert_eq!(symlink(b"../etc/ld.so.cache", b"link"), 0);
        assert_eq!(
            std::fs::read_link(fixture._upper.as_ref().unwrap().path().join("tmp/link")).unwrap(),
            std::path::Path::new("../etc/ld.so.cache"),
        );
        assert_eq!(fixture.venue_contents(&authority, b"link"), b"cache");
        assert_eq!(symlink(b"/etc/ld.so.cache", b"link"), -17);
        assert_eq!(symlink(b"", b"empty-target"), -2);
        assert_eq!(symlink(b"x", b""), -2);
        assert_eq!(symlink(b"x", b"missing/link"), -2);
        assert_eq!(symlink(b"x", b"/etc/ld.so.cache/link"), -20);
        assert_eq!(symlink(b"x", &[b'x'; 256]), -36);
        assert_eq!(
            fixture.child_call(
                &authority,
                36,
                [0, 999, 0, 0, 0, 0],
                &[(0, b"x"), (2, b"link")]
            ),
            -9,
        );
        assert_eq!(symlink(b"cycle", b"cycle"), 0);
        assert_eq!(symlink(b"x", b"cycle/child"), -40);
    }

    #[test]
    fn native_child_link_dispatch_preserves_inode_and_errno_matrix() {
        let fixture = mutation_child(Upper::Host);
        let authority = authority_of(&fixture.dispatcher).in_cwd("/tmp");
        let opened = fixture.venue_open(&authority, b"source", CREATE, 0o644);
        assert!(opened >= 0);
        assert_eq!(fixture.venue_write(opened, b"hardlink\n"), 9);
        let link = |source: &[u8], target: &[u8], flags| {
            fixture.child_call(
                &authority,
                37,
                [FDCWD as u64, 0, FDCWD as u64, 0, flags, 0],
                &[(1, source), (3, target)],
            )
        };
        assert_eq!(link(b"source", b"target", 0), 0);
        assert_eq!(fixture.venue_contents(&authority, b"target"), b"hardlink\n");
        use std::os::unix::fs::MetadataExt;
        let root = fixture._upper.as_ref().unwrap().path();
        let source = std::fs::metadata(root.join("tmp/source")).unwrap();
        let target = std::fs::metadata(root.join("tmp/target")).unwrap();
        assert_eq!(source.ino(), target.ino());
        assert_eq!(source.nlink(), 2);
        assert_eq!(link(b"source", b"target", 0), -17);
        assert_eq!(link(b"missing", b"another", 0), -2);
        assert_eq!(link(b"/tmp", b"directory-link", 0), -1);
        assert_eq!(link(b"source", b"/etc/ld.so.cache/link", 0), -20);
        assert_eq!(link(b"source", b"invalid-flags", 0x100), -22);
        assert_eq!(link(b"", b"empty-source", 0), -2);
        assert_eq!(link(b"source", b"", 0), -2);
        assert_eq!(link(b"source", &[b'x'; 256], 0), -36);
        assert_eq!(
            fixture.child_call(
                &authority,
                36,
                [0, FDCWD as u64, 0, 0, 0, 0],
                &[(0, b"source"), (2, b"source-link")],
            ),
            0,
        );
        assert_eq!(link(b"source-link", b"followed", 0x400), 0);
        assert_eq!(
            std::fs::metadata(root.join("tmp/followed")).unwrap().ino(),
            source.ino()
        );
        assert_eq!(
            fixture.child_call(
                &authority,
                37,
                [999, 0, FDCWD as u64, 0, 0, 0],
                &[(1, b"source"), (3, b"bad-source-fd")],
            ),
            -9,
        );
    }

    #[test]
    fn native_child_rename_dispatch_preserves_moves_noreplace_and_errno_matrix() {
        let fixture = mutation_child(Upper::Host);
        let authority = authority_of(&fixture.dispatcher).in_cwd("/tmp");
        let source = fixture.venue_open(&authority, b"source", CREATE, 0o644);
        let target = fixture.venue_open(&authority, b"target", CREATE, 0o644);
        assert_eq!(fixture.venue_write(source, b"source\n"), 7);
        assert_eq!(fixture.venue_write(target, b"target\n"), 7);
        let rename = |ordinal, old: &[u8], new: &[u8], flags| {
            fixture.child_call(
                &authority,
                ordinal,
                [FDCWD as u64, 0, FDCWD as u64, 0, flags, 0],
                &[(1, old), (3, new)],
            )
        };
        assert_eq!(rename(38, b"source", b"moved", 0), 0);
        assert_eq!(fixture.venue_open(&authority, b"source", 0, 0), -2);
        assert_eq!(fixture.venue_contents(&authority, b"moved"), b"source\n");
        assert_eq!(rename(276, b"moved", b"target", 1), -17);
        assert_eq!(fixture.venue_contents(&authority, b"target"), b"target\n");
        assert_eq!(rename(276, b"moved", b"noreplace", 1), 0);
        assert_eq!(rename(38, b"noreplace", b"target", 0), 0);
        assert_eq!(fixture.venue_contents(&authority, b"target"), b"source\n");
        assert_eq!(rename(38, b"missing", b"new", 0), -2);
        assert_eq!(rename(38, b"", b"new", 0), -2);
        assert_eq!(rename(38, b"target", b"/tmp", 0), -21);
        // A lower directory onto a file: ENOTDIR comes before EXDEV, as on
        // Docker overlay2 (#3577).
        assert_eq!(rename(38, b"/etc", b"target", 0), -20);
        assert_eq!(rename(38, b"target", b"/etc/ld.so.cache/x", 0), -20);
        assert_eq!(rename(38, b"target", &[b'x'; 256], 0), -36);
        assert_eq!(rename(276, b"target", b"x", 4), -22);
        assert_eq!(rename(276, b"target", b"x", 3), -22);
        assert_eq!(rename(276, b"target", b"x", 8), -22);
        assert_eq!(
            fixture.child_call(
                &authority,
                38,
                [999, 0, FDCWD as u64, 0, 0, 0],
                &[(1, b"x"), (3, b"new")],
            ),
            -9,
        );
        assert_eq!(
            fixture.child_call(
                &authority,
                37,
                [FDCWD as u64, 0, FDCWD as u64, 0, 0, 0],
                &[(1, b"target"), (3, b"same-inode")],
            ),
            0,
        );
        assert_eq!(rename(38, b"target", b"same-inode", 0), 0);
        assert_eq!(fixture.venue_contents(&authority, b"target"), b"source\n");
        assert_eq!(
            fixture.venue_contents(&authority, b"same-inode"),
            b"source\n"
        );
    }

    #[test]
    fn native_child_rename_refuses_directory_and_memory_name_publication_before_effects() {
        for upper in [Upper::Memory, Upper::Host] {
            let fixture = mutation_child(upper);
            let authority = authority_of(&fixture.dispatcher).in_cwd("/tmp");
            let file = fixture.venue_open(&authority, b"old", CREATE, 0o644);
            assert_eq!(fixture.venue_write(file, b"kept"), 4);
            let rename = |old: &[u8], new: &[u8]| {
                fixture.child_call(
                    &authority,
                    38,
                    [FDCWD as u64, 0, FDCWD as u64, 0, 0, 0],
                    &[(1, old), (3, new)],
                )
            };
            // A directory created in the upper still needs the task's name
            // publication, so a native caller stays refused before effects.
            assert_eq!(
                fixture.child_call(
                    &authority,
                    34,
                    [FDCWD as u64, 0, 0o755, 0, 0, 0],
                    &[(1, b"upper-dir")],
                ),
                0
            );
            assert_eq!(rename(b"upper-dir", b"/moved-dir"), -38);
            assert_eq!(fixture.venue_open(&authority, b"/moved-dir", 0, 0), -2);
            // A lower directory is answered EXDEV before any effect (#3577).
            assert_eq!(rename(b"/tmp", b"/moved-tmp"), -18);
            assert_eq!(fixture.venue_contents(&authority, b"old"), b"kept");
            assert_eq!(fixture.venue_open(&authority, b"/moved-tmp", 0, 0), -2);
            if matches!(upper, Upper::Memory) {
                assert_eq!(rename(b"old", b"new"), -38);
                assert_eq!(fixture.venue_contents(&authority, b"old"), b"kept");
                assert_eq!(fixture.venue_open(&authority, b"new", 0, 0), -2);
                assert_eq!(fixture.venue_write(file, b"-still-old"), 10);
                assert_eq!(
                    fixture.venue_contents(&authority, b"old"),
                    b"kept-still-old"
                );
            } else {
                let swap = fixture.venue_open(&authority, b"swap", CREATE, 0o644);
                assert_eq!(fixture.venue_write(swap, b"swap"), 4);
                assert_eq!(
                    fixture.child_call(
                        &authority,
                        276,
                        [FDCWD as u64, 0, FDCWD as u64, 0, 2, 0],
                        &[(1, b"old"), (3, b"swap")],
                    ),
                    0
                );
                assert_eq!(fixture.venue_contents(&authority, b"old"), b"swap");
                assert_eq!(fixture.venue_contents(&authority, b"swap"), b"kept");
                assert_eq!(
                    fixture.child_call(
                        &authority,
                        36,
                        [0, FDCWD as u64, 0, 0, 0, 0],
                        &[(0, b"swap"), (2, b"old-link")],
                    ),
                    0
                );
                assert_eq!(rename(b"old-link", b"new-link"), 0);
                assert_eq!(fixture.venue_contents(&authority, b"new-link"), b"kept");
            }
        }
    }

    /// #3577: through the production venue (ring staging, then the carrier's
    /// host-file service), a fork child's rename of a lower-backed directory
    /// in the layered root answers EXDEV, as Docker overlay2 does, and keeps
    /// the source and its children. Before the fix it was a counted ENOSYS
    /// refusal, which `mv` cannot fall back from.
    #[test]
    fn native_child_rename_of_lower_directory_answers_exdev_and_keeps_children() {
        for upper in [Upper::Memory, Upper::Host] {
            let fixture = mutation_child(upper);
            let authority = authority_of(&fixture.dispatcher).in_cwd("/");
            let rename = |old: &[u8], new: &[u8], flags: u64| {
                fixture.child_call(
                    &authority,
                    276,
                    [FDCWD as u64, 0, FDCWD as u64, 0, flags, 0],
                    &[(1, old), (3, new)],
                )
            };
            // Lower-only directory, renamed within its parent.
            assert_eq!(rename(b"/usr/lib", b"/usr/lib.moved", 0), -18, "{upper:?}");
            assert_eq!(
                fixture.venue_contents(&authority, b"/usr/lib/libc.so.6"),
                b"\x7fELF-libc-bytes"
            );
            assert_eq!(fixture.venue_open(&authority, b"/usr/lib.moved", 0, 0), -2);
            // Onto a non-empty lower directory: EXDEV before ENOTEMPTY.
            assert_eq!(rename(b"/usr/lib", b"/etc", 0), -18, "{upper:?}");
            // RENAME_NOREPLACE onto a free name, and RENAME_EXCHANGE with a
            // lower directory on either side, are the same refused move.
            assert_eq!(rename(b"/usr/lib", b"/usr/lib2", 1), -18, "{upper:?}");
            assert_eq!(
                rename(b"/usr/lib", b"/etc/ld.so.cache", 2),
                -18,
                "{upper:?}"
            );
            assert_eq!(
                rename(b"/etc/ld.so.cache", b"/usr/lib", 2),
                -18,
                "{upper:?}"
            );
            assert_eq!(
                fixture.venue_contents(&authority, b"/etc/ld.so.cache"),
                b"cache"
            );
            // The same name is still the no-op.
            assert_eq!(rename(b"/usr/lib", b"/usr/lib", 0), 0, "{upper:?}");
            // A merged directory (an upper child beside lower children) is
            // still lower-backed: EXDEV, and both children survive.
            let created = fixture.venue_open(&authority, b"/etc/upper-child", CREATE, 0o644);
            assert!(created >= 0, "{upper:?}: create upper child: {created}");
            assert_eq!(fixture.venue_write(created, b"upper"), 5);
            assert_eq!(rename(b"/etc", b"/etc.moved", 0), -18, "{upper:?}");
            assert_eq!(
                fixture.venue_contents(&authority, b"/etc/upper-child"),
                b"upper"
            );
            assert_eq!(
                fixture.venue_contents(&authority, b"/etc/ld.so.cache"),
                b"cache"
            );
            assert_eq!(fixture.venue_open(&authority, b"/etc.moved", 0, 0), -2);
        }
    }

    /// [`native_child_rename_of_lower_directory_answers_exdev_and_keeps_children`]
    /// for an x86_64 fork child: `rename(2)` (82) and `renameat2(2)` (316)
    /// decoded by the production x86 entry decoder reach the same shared
    /// owner and answer the same EXDEV (#3577).
    #[test]
    fn native_x86_child_rename_of_lower_directory_answers_exdev_and_keeps_children() {
        for upper in [Upper::Memory, Upper::Host] {
            let fixture = mutation_child(upper);
            let authority = authority_of(&fixture.dispatcher).in_cwd("/");
            let rename = |old: &[u8], new: &[u8]| {
                fixture.child_call_x86(&authority, 82, [0; 6], &[(0, old), (1, new)])
            };
            let renameat2 = |old: &[u8], new: &[u8], flags: u64| {
                fixture.child_call_x86(
                    &authority,
                    316,
                    [FDCWD as u64, 0, FDCWD as u64, 0, flags, 0],
                    &[(1, old), (3, new)],
                )
            };
            assert_eq!(rename(b"/usr/lib", b"/usr/lib.moved"), -18, "{upper:?}");
            assert_eq!(
                renameat2(b"/usr/lib", b"/usr/lib.moved", 1),
                -18,
                "{upper:?}"
            );
            assert_eq!(
                renameat2(b"/etc/ld.so.cache", b"/usr/lib", 2),
                -18,
                "{upper:?}"
            );
            assert_eq!(rename(b"/usr/lib", b"/etc/ld.so.cache"), -20, "{upper:?}");
            assert_eq!(rename(b"/usr/lib", b"/usr/lib"), 0, "{upper:?}");
            assert_eq!(
                fixture.venue_contents(&authority, b"/usr/lib/libc.so.6"),
                b"\x7fELF-libc-bytes"
            );
            assert_eq!(fixture.venue_open(&authority, b"/usr/lib.moved", 0, 0), -2);
        }
    }

    /// #3590: through the production native host-file venue (ring staging,
    /// then the carrier's host-file service), a fork child's rename of a lower
    /// file in the layered host root succeeds in all three cases (same
    /// directory, across directories, and over an existing lower file), keeps
    /// the content and guest `st_ino` (via both `newfstatat` and `fstat`), and
    /// makes the old name `ENOENT`. Before the fix it was a counted `ENOSYS`
    /// (-38) because `native_rename_source_supported` checked only the upper.
    #[test]
    fn native_child_rename_of_lower_file_succeeds_and_keeps_inode() {
        let fixture = mutation_child(Upper::Host);
        let authority = authority_of(&fixture.dispatcher).in_cwd("/");
        let stat_ino = |path: &[u8]| -> u64 {
            let (rc, bytes) = fixture.result(
                Some(&authority),
                record(
                    fixture.table,
                    HostFileOp::Newfstatat,
                    FDCWD,
                    [0; 4],
                    path,
                    carrick_personality_linux::native_host_file::LINUX_STAT_BYTES,
                ),
            );
            assert_eq!(rc, 0, "stat {}", String::from_utf8_lossy(path));
            <carrick_abi::LinuxStat as zerocopy::FromBytes>::read_from_bytes(&bytes)
                .unwrap()
                .st_ino
        };
        let fstat_ino = |fd: i64| -> u64 {
            let (rc, bytes) = fixture.result(
                Some(&authority),
                record(
                    fixture.table,
                    HostFileOp::Fstat,
                    fd as i32,
                    [0; 4],
                    b"",
                    carrick_personality_linux::native_host_file::LINUX_STAT_BYTES,
                ),
            );
            assert_eq!(rc, 0, "fstat fd {fd}");
            <carrick_abi::LinuxStat as zerocopy::FromBytes>::read_from_bytes(&bytes)
                .unwrap()
                .st_ino
        };
        let rename = |old: &[u8], new: &[u8], flags: u64| {
            fixture.child_call(
                &authority,
                276,
                [FDCWD as u64, 0, FDCWD as u64, 0, flags, 0],
                &[(1, old), (3, new)],
            )
        };

        // 1. Same directory: /etc/ld.so.cache -> /etc/ld.so.cache.moved
        let ino_same = stat_ino(b"/etc/ld.so.cache");
        assert_eq!(rename(b"/etc/ld.so.cache", b"/etc/ld.so.cache.moved", 0), 0);
        assert_eq!(
            fixture.venue_open(&authority, b"/etc/ld.so.cache", 0, 0),
            -2
        );
        assert_eq!(
            fixture.venue_contents(&authority, b"/etc/ld.so.cache.moved"),
            b"cache"
        );
        assert_eq!(stat_ino(b"/etc/ld.so.cache.moved"), ino_same);
        let fd = fixture.venue_open(&authority, b"/etc/ld.so.cache.moved", 0, 0);
        assert!(fd >= 0);
        assert_eq!(fstat_ino(fd), ino_same);

        // 2. Across directories: /usr/lib/libc.so.6 -> /tmp/libc.so.6
        let ino_cross = stat_ino(b"/usr/lib/libc.so.6");
        assert_eq!(rename(b"/usr/lib/libc.so.6", b"/tmp/libc.so.6", 0), 0);
        assert_eq!(
            fixture.venue_open(&authority, b"/usr/lib/libc.so.6", 0, 0),
            -2
        );
        assert_eq!(
            fixture.venue_contents(&authority, b"/tmp/libc.so.6"),
            b"\x7fELF-libc-bytes"
        );
        assert_eq!(stat_ino(b"/tmp/libc.so.6"), ino_cross);

        // 3. Over an existing lower file: fresh fixture so both sides are lower.
        let over = mutation_child(Upper::Host);
        let over_auth = authority_of(&over.dispatcher).in_cwd("/");
        let over_stat_ino = |path: &[u8]| -> u64 {
            let (rc, bytes) = over.result(
                Some(&over_auth),
                record(
                    over.table,
                    HostFileOp::Newfstatat,
                    FDCWD,
                    [0; 4],
                    path,
                    carrick_personality_linux::native_host_file::LINUX_STAT_BYTES,
                ),
            );
            assert_eq!(rc, 0, "stat {}", String::from_utf8_lossy(path));
            <carrick_abi::LinuxStat as zerocopy::FromBytes>::read_from_bytes(&bytes)
                .unwrap()
                .st_ino
        };
        let ino_src = over_stat_ino(b"/etc/ld.so.cache");
        let ino_dst_old = over_stat_ino(b"/usr/lib/libc.so.6");
        assert_ne!(ino_src, ino_dst_old);
        assert_eq!(
            over.child_call(
                &over_auth,
                38,
                [FDCWD as u64, 0, FDCWD as u64, 0, 0, 0],
                &[(1, b"/etc/ld.so.cache"), (3, b"/usr/lib/libc.so.6")],
            ),
            0
        );
        assert_eq!(over.venue_open(&over_auth, b"/etc/ld.so.cache", 0, 0), -2);
        assert_eq!(
            over.venue_contents(&over_auth, b"/usr/lib/libc.so.6"),
            b"cache"
        );
        assert_eq!(over_stat_ino(b"/usr/lib/libc.so.6"), ino_src);
    }

    /// [`native_child_rename_of_lower_file_succeeds_and_keeps_inode`] for an
    /// x86_64 fork child: `rename(2)` (82) and `renameat2(2)` (316) decoded by
    /// the production x86 entry decoder reach the same shared `carrick-vfs`
    /// implementation (#3590).
    #[test]
    fn native_x86_child_rename_of_lower_file_succeeds_and_keeps_inode() {
        let fixture = mutation_child(Upper::Host);
        let authority = authority_of(&fixture.dispatcher).in_cwd("/");
        let stat_ino = |path: &[u8]| -> u64 {
            let (rc, bytes) = fixture.result(
                Some(&authority),
                record(
                    fixture.table,
                    HostFileOp::Newfstatat,
                    FDCWD,
                    [0; 4],
                    path,
                    carrick_personality_linux::native_host_file::LINUX_STAT_BYTES,
                ),
            );
            assert_eq!(rc, 0, "stat {}", String::from_utf8_lossy(path));
            <carrick_abi::LinuxStat as zerocopy::FromBytes>::read_from_bytes(&bytes)
                .unwrap()
                .st_ino
        };
        let rename = |old: &[u8], new: &[u8]| {
            fixture.child_call_x86(&authority, 82, [0; 6], &[(0, old), (1, new)])
        };
        let renameat2 = |old: &[u8], new: &[u8], flags: u64| {
            fixture.child_call_x86(
                &authority,
                316,
                [FDCWD as u64, 0, FDCWD as u64, 0, flags, 0],
                &[(1, old), (3, new)],
            )
        };

        let ino_same = stat_ino(b"/etc/ld.so.cache");
        assert_eq!(rename(b"/etc/ld.so.cache", b"/etc/ld.so.cache.moved"), 0);
        assert_eq!(
            fixture.venue_open(&authority, b"/etc/ld.so.cache", 0, 0),
            -2
        );
        assert_eq!(
            fixture.venue_contents(&authority, b"/etc/ld.so.cache.moved"),
            b"cache"
        );
        assert_eq!(stat_ino(b"/etc/ld.so.cache.moved"), ino_same);

        let ino_cross = stat_ino(b"/usr/lib/libc.so.6");
        assert_eq!(renameat2(b"/usr/lib/libc.so.6", b"/tmp/libc.so.6", 0), 0);
        assert_eq!(
            fixture.venue_open(&authority, b"/usr/lib/libc.so.6", 0, 0),
            -2
        );
        assert_eq!(
            fixture.venue_contents(&authority, b"/tmp/libc.so.6"),
            b"\x7fELF-libc-bytes"
        );
        assert_eq!(stat_ino(b"/tmp/libc.so.6"), ino_cross);

        // Second rename of the copied-up file keeps the original lower st_ino.
        assert_eq!(rename(b"/tmp/libc.so.6", b"/tmp/libc.so.6.again"), 0);
        assert_eq!(stat_ino(b"/tmp/libc.so.6.again"), ino_cross);
    }

    /// The three guest operations that copy a lower file up (#3615).
    #[derive(Clone, Copy, Debug)]
    enum CopyUpTrigger {
        WritableOpen,
        HardLink,
        Rename,
    }

    /// #3615: a copy-up whose content write fails (an injected mid-copy
    /// `ENOSPC`) must publish nothing. Through the production native venue,
    /// for each trigger (writable open, hard link, rename) and the given
    /// ISA's entry decoder: the call answers `ENOSPC`, the guest still reads
    /// the complete lower contents under the lower name with the lower
    /// `st_ino`, the link or rename target stays absent, and no staging file
    /// is left in the upper. Rerunning the same call without the fault then
    /// copies up and succeeds.
    fn copy_up_write_failure_keeps_complete_lower(trigger: CopyUpTrigger, x86: bool) {
        use carrick_vfs::fs_backend::host::test_copy_up_fault::Step;
        copy_up_failure_keeps_complete_lower(trigger, x86, Step::Write, libc::ENOSPC);
    }

    /// [`copy_up_write_failure_keeps_complete_lower`] with the fault on the
    /// given host step: `step` fails with host `errno`, and the guest call
    /// answers that errno.
    fn copy_up_failure_keeps_complete_lower(
        trigger: CopyUpTrigger,
        x86: bool,
        step: carrick_vfs::fs_backend::host::test_copy_up_fault::Step,
        errno: i32,
    ) {
        copy_up_failure_keeps_complete_lower_with_mode(trigger, x86, step, errno, None);
    }

    /// [`copy_up_failure_keeps_complete_lower`] over a lower file with host
    /// mode `lower_mode` (a mode without owner read-write is stored in the
    /// guest-mode xattr).
    fn copy_up_failure_keeps_complete_lower_with_mode(
        trigger: CopyUpTrigger,
        x86: bool,
        step: carrick_vfs::fs_backend::host::test_copy_up_fault::Step,
        errno: i32,
        lower_mode: Option<u32>,
    ) {
        use carrick_vfs::fs_backend::host::test_copy_up_fault;
        const LOWER: &[u8] = b"\x7fELF-libc-bytes";
        const SRC: &[u8] = b"/usr/lib/libc.so.6";
        const DST: &[u8] = b"/tmp/libc.so.6";
        // A lower owned by a non-root guest user, with a distinctive mtime:
        // a copy-up must publish both with its bytes.
        const LOWER_UID: u32 = 0x8001_2345;
        const LOWER_GID: u32 = 0x4003_6789;
        const LOWER_MTIME: (i64, i64) = (1_234_567_891, 987_654_321);
        let lower = rootfs();
        {
            use carrick_vfs::fs_backend::FsBackend as _;
            let lower_backend =
                carrick_vfs::fs_backend::HostFsBackend::from_path(lower.path()).unwrap();
            lower_backend
                .set_owner(
                    "/usr/lib/libc.so.6",
                    Some(carrick_abi::NsUid::new(LOWER_UID)),
                    Some(carrick_abi::NsGid::new(LOWER_GID)),
                )
                .unwrap();
            lower_backend
                .set_times("/usr/lib/libc.so.6", None, Some(LOWER_MTIME), false)
                .unwrap();
        }
        if let Some(mode) = lower_mode {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(
                lower.path().join("usr/lib/libc.so.6"),
                std::fs::Permissions::from_mode(mode),
            )
            .unwrap();
        }
        {
            let fixture = mutation_child_over(Upper::Host, lower);
            let authority = authority_of(&fixture.dispatcher).in_cwd("/");
            let stat = |path: &[u8]| -> carrick_abi::LinuxStat {
                let (rc, bytes) = fixture.result(
                    Some(&authority),
                    record(
                        fixture.table,
                        HostFileOp::Newfstatat,
                        FDCWD,
                        [0; 4],
                        path,
                        carrick_personality_linux::native_host_file::LINUX_STAT_BYTES,
                    ),
                );
                assert_eq!(rc, 0, "stat {}", String::from_utf8_lossy(path));
                <carrick_abi::LinuxStat as zerocopy::FromBytes>::read_from_bytes(&bytes).unwrap()
            };
            let stat_ino = |path: &[u8]| stat(path).st_ino;
            let call = || -> i64 {
                let rdwr = carrick_abi::LINUX_O_RDWR;
                match (trigger, x86) {
                    (CopyUpTrigger::WritableOpen, false) => fixture.child_call(
                        &authority,
                        56,
                        [FDCWD as u64, 0, rdwr, 0, 0, 0],
                        &[(1, SRC)],
                    ),
                    (CopyUpTrigger::WritableOpen, true) => fixture.child_call_x86(
                        &authority,
                        257,
                        [FDCWD as u64, 0, rdwr, 0, 0, 0],
                        &[(1, SRC)],
                    ),
                    (CopyUpTrigger::HardLink, false) => fixture.child_call(
                        &authority,
                        37,
                        [FDCWD as u64, 0, FDCWD as u64, 0, 0, 0],
                        &[(1, SRC), (3, DST)],
                    ),
                    (CopyUpTrigger::HardLink, true) => {
                        fixture.child_call_x86(&authority, 86, [0; 6], &[(0, SRC), (1, DST)])
                    }
                    (CopyUpTrigger::Rename, false) => fixture.child_call(
                        &authority,
                        38,
                        [FDCWD as u64, 0, FDCWD as u64, 0, 0, 0],
                        &[(1, SRC), (3, DST)],
                    ),
                    (CopyUpTrigger::Rename, true) => {
                        fixture.child_call_x86(&authority, 82, [0; 6], &[(0, SRC), (1, DST)])
                    }
                }
            };
            let staging_residue =
                || copy_up_staging_residue(fixture._upper.as_ref().unwrap().path());

            let lower_ino = stat_ino(SRC);
            let lower_mode = stat(SRC).st_mode;
            // (uid, gid, mtime sec, mtime nsec) as the guest stats them.
            let owner_and_mtime = |path: &[u8]| {
                let st = stat(path);
                (st.st_uid, st.st_gid, st.st_mtime, st.st_mtime_nsec)
            };
            let lower_meta = owner_and_mtime(SRC);
            assert_eq!(
                lower_meta,
                (LOWER_UID, LOWER_GID, LOWER_MTIME.0, LOWER_MTIME.1 as u64),
                "the lower fixture carries its owner and mtime"
            );
            test_copy_up_fault::fail_next(step, errno);
            let failed = call();
            let consumed = !test_copy_up_fault::armed();
            test_copy_up_fault::disarm();
            assert!(
                consumed,
                "{trigger:?} x86={x86}: the copy-up never reached {step:?}"
            );
            assert_eq!(
                fixture.venue_contents(&authority, SRC),
                LOWER,
                "{trigger:?} x86={x86} {step:?}: a failed copy-up published partial contents"
            );
            assert_eq!(failed, -i64::from(errno), "{trigger:?} x86={x86}: {step:?}");
            assert_eq!(stat_ino(SRC), lower_ino, "{trigger:?} x86={x86}");
            assert_eq!(
                owner_and_mtime(SRC),
                lower_meta,
                "{trigger:?} x86={x86} {step:?}: a failed copy-up published an upper \
                 without the lower owner and mtime"
            );
            assert_eq!(
                fixture.venue_open(&authority, DST, carrick_abi::LINUX_O_RDONLY, 0),
                -2,
                "{trigger:?} x86={x86}: the target was published"
            );
            assert_eq!(staging_residue(), Vec::<std::path::PathBuf>::new());

            // The same call without the fault copies up and succeeds.
            let rc = call();
            assert!(rc >= 0, "{trigger:?} x86={x86}: rerun answered {rc}");
            let published = match trigger {
                CopyUpTrigger::WritableOpen => SRC,
                CopyUpTrigger::HardLink | CopyUpTrigger::Rename => DST,
            };
            assert_eq!(fixture.venue_contents(&authority, published), LOWER);
            assert_eq!(stat_ino(published), lower_ino, "{trigger:?} x86={x86}");
            // The staging file is created 0600; the lower's mode is applied
            // before publication.
            assert_eq!(
                { stat(published).st_mode },
                lower_mode,
                "{trigger:?} x86={x86}: the copy-up lost the lower mode"
            );
            assert_eq!(
                owner_and_mtime(published),
                lower_meta,
                "{trigger:?} x86={x86}: the copy-up lost the lower owner or mtime"
            );
            assert_eq!(staging_residue(), Vec::<std::path::PathBuf>::new());
        }
    }

    /// Host-side identity of one lower file: mode, uid, gid, mtime and its
    /// sorted xattr names. The shared image-layer cache must never change.
    /// Mode, uid, gid, mtime, mtime_nsec and sorted xattr names.
    type LowerHostIdentity = (u32, u32, u32, i64, i64, Vec<String>);

    fn lower_host_identity(path: &std::path::Path) -> LowerHostIdentity {
        use std::os::unix::fs::MetadataExt as _;
        let meta = std::fs::symlink_metadata(path).unwrap();
        let c = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
        let mut names = vec![0u8; 4096];
        // SAFETY: `c` is NUL-terminated; `names` is writable for its length.
        let len = unsafe {
            carrick_portable::llistxattr(c.as_ptr(), names.as_mut_ptr().cast(), names.len())
        };
        assert!(len >= 0, "llistxattr: {}", std::io::Error::last_os_error());
        names.truncate(len as usize);
        let mut list: Vec<String> = names
            .split(|&b| b == 0)
            .filter(|n| !n.is_empty())
            .map(|n| String::from_utf8_lossy(n).into_owned())
            .collect();
        list.sort();
        (
            meta.mode(),
            meta.uid(),
            meta.gid(),
            meta.mtime(),
            meta.mtime_nsec(),
            list,
        )
    }

    /// One fd metadata call of [`fd_metadata_on_a_lower_descriptor_copies_up`].
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum FdMeta {
        Fchmod,
        Fchown,
        Futimens,
        Fsetxattr,
    }

    /// #3963: `fchmod`, `fchown`, `futimens` and `fsetxattr` through an
    /// `O_RDONLY` descriptor of an immutable-lower file, served by the
    /// production native venue for the given ISA's entry decoder. Each call
    /// runs alone on its own still-lower file, so each fd site's lower branch
    /// is exercised by itself. Each answers 0 and lands as Docker's overlay2
    /// copy-up does: `fstat(fd)` and `stat(path)` report the change with
    /// `st_ino` unchanged and the other attributes kept, and `getxattr`
    /// reads a set value back. Every lower file's host mode, owner, mtime,
    /// xattr names and bytes stay exactly as they were.
    fn fd_metadata_on_a_lower_descriptor_copies_up(x86: bool) {
        const OPS: [FdMeta; 4] = [
            FdMeta::Fchmod,
            FdMeta::Fchown,
            FdMeta::Futimens,
            FdMeta::Fsetxattr,
        ];
        const BYTES: &[u8] = b"\x7fELF-lower-bytes";
        // Distinct high-bit values a truncated or sign-extended word would
        // not reproduce.
        const UID: u32 = 0x8001_2345;
        const GID: u32 = 0x4003_6789;
        const MTIME: (i64, i64) = (1_100_000_000, 700_000_001);
        let lower = rootfs();
        let mut lower_before = Vec::new();
        for op in OPS {
            let file = lower.path().join(format!("usr/lib/{op:?}"));
            std::fs::write(&file, BYTES).unwrap();
            lower_before.push((file.clone(), lower_host_identity(&file)));
        }
        let fixture = mutation_child_over(Upper::Host, lower);
        let authority = authority_of(&fixture.dispatcher).in_cwd("/");
        let decode = |stat: &[u8]| {
            let st = <LinuxStat as zerocopy::FromBytes>::read_from_bytes(stat).unwrap();
            (
                st.st_ino,
                st.st_mode,
                st.st_uid,
                st.st_gid,
                st.st_mtime,
                st.st_mtime_nsec,
            )
        };
        let stat_path = |path: &[u8]| {
            let (rc, bytes) = fixture.result(
                Some(&authority),
                record(
                    fixture.table,
                    HostFileOp::Newfstatat,
                    FDCWD,
                    [0; 4],
                    path,
                    core::mem::size_of::<LinuxStat>(),
                ),
            );
            assert_eq!(rc, 0, "x86={x86}: stat");
            decode(&bytes)
        };
        let fstat = |fd: i64| {
            let (rc, bytes) = fixture.result(
                Some(&authority),
                record(
                    fixture.table,
                    HostFileOp::Fstat,
                    fd as i32,
                    [0; 4],
                    b"",
                    core::mem::size_of::<LinuxStat>(),
                ),
            );
            assert_eq!(rc, 0, "x86={x86}: fstat");
            decode(&bytes)
        };
        let call = |arm: u64, native: u64, args: [u64; 6], inputs: &[(usize, &[u8])]| {
            if x86 {
                fixture.child_call_x86(&authority, native, args, inputs)
            } else {
                fixture.child_call(&authority, arm, args, inputs)
            }
        };
        let mut times = Vec::new();
        for word in [1_000_000_000i64, 500_000_000, MTIME.0, MTIME.1] {
            times.extend_from_slice(&word.to_le_bytes());
        }
        for op in OPS {
            let path = format!("/usr/lib/{op:?}");
            let path = path.as_bytes();
            let before = stat_path(path);
            let fd = fixture.venue_open(&authority, path, LINUX_O_RDONLY, 0);
            assert!(fd >= 0, "x86={x86} {op:?}: open: {fd}");
            let fdu = fd as u64;
            let (rc, expected) = match op {
                FdMeta::Fchmod => (
                    call(52, 91, [fdu, 0o600, 0, 0, 0, 0], &[]),
                    (before.0, 0o100_600, before.2, before.3, before.4, before.5),
                ),
                FdMeta::Fchown => (
                    call(55, 93, [fdu, u64::from(UID), u64::from(GID), 0, 0, 0], &[]),
                    (before.0, before.1, UID, GID, before.4, before.5),
                ),
                FdMeta::Futimens => (
                    call(88, 280, [fdu, 0, 0, 0, 0, 0], &[(2, &times)]),
                    (
                        before.0,
                        before.1,
                        before.2,
                        before.3,
                        MTIME.0,
                        MTIME.1 as u64,
                    ),
                ),
                FdMeta::Fsetxattr => (
                    call(
                        7,
                        190,
                        [fdu, 0, 0, 2, 0, 0],
                        &[(1, b"user.fdmeta\0"), (2, b"v1")],
                    ),
                    before,
                ),
            };
            assert_eq!(rc, 0, "x86={x86}: {op:?}");
            assert_eq!(
                stat_path(path),
                expected,
                "x86={x86}: stat(path) after {op:?}"
            );
            assert_eq!(fstat(fd), expected, "x86={x86}: fstat(fd) after {op:?}");
            if op == FdMeta::Fsetxattr {
                let mut query = path.to_vec();
                query.extend_from_slice(b"\0user.fdmeta\0");
                let (rc, value) = fixture.result(
                    Some(&authority),
                    record(
                        fixture.table,
                        HostFileOp::GetXattr,
                        FDCWD,
                        [0; 4],
                        &query,
                        16,
                    ),
                );
                assert_eq!(
                    (rc, value.as_slice()),
                    (2, &b"v1"[..]),
                    "x86={x86}: getxattr"
                );
            }
            assert_eq!(
                fixture.venue_contents(&authority, path),
                BYTES,
                "x86={x86}: the copied-up contents after {op:?}"
            );
        }
        for (file, before) in lower_before {
            assert_eq!(
                lower_host_identity(&file),
                before,
                "x86={x86}: the immutable lower {file:?} changed mode, owner, mtime or xattrs"
            );
            assert_eq!(std::fs::read(&file).unwrap(), BYTES);
        }
    }

    #[test]
    fn fd_metadata_on_a_lower_descriptor_copies_up_arm() {
        fd_metadata_on_a_lower_descriptor_copies_up(false);
    }

    #[test]
    fn fd_metadata_on_a_lower_descriptor_copies_up_x86() {
        fd_metadata_on_a_lower_descriptor_copies_up(true);
    }

    /// The native fd calls of the #3963 held-file witnesses for one ISA:
    /// `(arm ordinal, x86_64 number)`.
    const FCHMOD: (u64, u64) = (52, 91);
    const FCHOWN: (u64, u64) = (55, 93);
    const UNLINKAT: (u64, u64) = (35, 263);
    const RENAMEAT: (u64, u64) = (38, 264);
    const FSETXATTR: (u64, u64) = (7, 190);
    const FCHMODAT: (u64, u64) = (53, 268);

    /// A lower-file fixture for the #3963 held-file witnesses: `files` are
    /// written into the immutable lower with distinct bytes, and their host
    /// identities recorded.
    struct HeldLower {
        fixture: Fixture,
        authority: CallerAccess,
        lower: Vec<(std::path::PathBuf, LowerHostIdentity)>,
        x86: bool,
    }

    impl HeldLower {
        fn new(x86: bool, files: &[&str]) -> Self {
            Self::with_modes(x86, files, None)
        }

        /// [`Self::new`] with each lower file's host mode set to `mode`
        /// (set-ID bits included) before its identity is recorded.
        fn with_modes(x86: bool, files: &[&str], mode: Option<&[u32]>) -> Self {
            use std::os::unix::fs::PermissionsExt as _;
            let lower = rootfs();
            let mut recorded = Vec::new();
            for (at, name) in files.iter().enumerate() {
                let file = lower.path().join(format!("usr/lib/{name}"));
                std::fs::write(&file, format!("\x7fELF-{name}")).unwrap();
                if let Some(modes) = mode {
                    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(modes[at]))
                        .unwrap();
                }
                recorded.push((file.clone(), lower_host_identity(&file)));
            }
            let fixture = mutation_child_over(Upper::Host, lower);
            let authority = authority_of(&fixture.dispatcher).in_cwd("/");
            Self {
                fixture,
                authority,
                lower: recorded,
                x86,
            }
        }

        fn call(&self, numbers: (u64, u64), args: [u64; 6], inputs: &[(usize, &[u8])]) -> i64 {
            if self.x86 {
                self.fixture
                    .child_call_x86(&self.authority, numbers.1, args, inputs)
            } else {
                self.fixture
                    .child_call(&self.authority, numbers.0, args, inputs)
            }
        }

        fn open(&self, path: &[u8]) -> i64 {
            let fd = self
                .fixture
                .venue_open(&self.authority, path, LINUX_O_RDONLY, 0);
            assert!(fd >= 0, "x86={}: open {path:?}: {fd}", self.x86);
            fd
        }

        /// `(rc, st_ino, st_mode)` of `fstat(fd)`.
        fn fstat(&self, fd: i64) -> (i64, u64, u32) {
            let (rc, bytes) = self.fixture.result(
                Some(&self.authority),
                record(
                    self.fixture.table,
                    HostFileOp::Fstat,
                    fd as i32,
                    [0; 4],
                    b"",
                    core::mem::size_of::<LinuxStat>(),
                ),
            );
            if rc != 0 {
                return (rc, 0, 0);
            }
            let st = <LinuxStat as zerocopy::FromBytes>::read_from_bytes(&bytes).unwrap();
            (rc, st.st_ino, st.st_mode)
        }

        /// `(st_ino, st_mode)` of `stat(path)`.
        fn stat(&self, path: &[u8]) -> (u64, u32) {
            let (rc, bytes) = self.fixture.result(
                Some(&self.authority),
                record(
                    self.fixture.table,
                    HostFileOp::Newfstatat,
                    FDCWD,
                    [0; 4],
                    path,
                    core::mem::size_of::<LinuxStat>(),
                ),
            );
            assert_eq!(rc, 0, "x86={}: stat {path:?}", self.x86);
            let st = <LinuxStat as zerocopy::FromBytes>::read_from_bytes(&bytes).unwrap();
            (st.st_ino, st.st_mode)
        }

        /// How many fd metadata calls the dispatcher refused for `reason`
        /// (the counted, named `EROFS` of #3963).
        fn refusals(&self, reason: crate::dispatch::fs::state::HeldLowerRefusal) -> u64 {
            self.fixture.dispatcher.fs.held_lower_refusals.count(reason)
        }

        fn assert_lower_unchanged(&self) {
            for (file, before) in &self.lower {
                assert_eq!(
                    &lower_host_identity(file),
                    before,
                    "x86={}: the immutable lower {file:?} changed",
                    self.x86
                );
            }
        }
    }

    /// #3963 review P0 1: an fd metadata call is bound to the file the
    /// descriptor HOLDS, never to the name it was opened by. A lower file is
    /// opened, another file is renamed over its name, then `fchmod(fd)`: the
    /// replacement keeps its mode and inode, the held fd keeps its inode, and
    /// the lower is untouched. Red on the pre-round-2 head: the path setter
    /// chmod-ed the replacement and the re-target swapped the fd onto it.
    fn fd_metadata_after_rename_over_never_touches_the_replacement(x86: bool) {
        let held = HeldLower::new(x86, &["held", "other"]);
        let fd = held.open(b"/usr/lib/held");
        let (_, held_ino, held_mode) = held.fstat(fd);
        let (other_ino, other_mode) = held.stat(b"/usr/lib/other");
        assert_ne!(held_ino, other_ino);
        assert_eq!(other_mode, 0o100_644);
        assert_eq!(
            held.call(
                RENAMEAT,
                [FDCWD as u64, 0, FDCWD as u64, 0, 0, 0],
                &[(1, b"/usr/lib/other\0"), (3, b"/usr/lib/held\0")],
            ),
            0,
            "x86={x86}: rename-over"
        );
        use crate::dispatch::fs::state::HeldLowerRefusal;
        assert_eq!(held.refusals(HeldLowerRefusal::NameReplaced), 0);
        let rc = held.call(FCHMOD, [fd as u64, 0o600, 0, 0, 0, 0], &[]);
        assert_eq!(
            rc,
            -i64::from(LINUX_EROFS.get()),
            "x86={x86}: fchmod of a held lower file whose name now names another file"
        );
        assert_eq!(
            held.refusals(HeldLowerRefusal::NameReplaced),
            1,
            "x86={x86}: the fchmod EROFS was not counted as a named held-lower refusal"
        );
        assert_eq!(
            held.stat(b"/usr/lib/held").1,
            other_mode,
            "x86={x86}: fchmod of the held fd changed the replacement's mode"
        );
        assert_eq!(
            held.call(
                FSETXATTR,
                [fd as u64, 0, 0, 2, 0, 0],
                &[(1, b"user.fdmeta\0"), (2, b"v1")],
            ),
            -i64::from(LINUX_EROFS.get()),
            "x86={x86}: fsetxattr of a held lower file whose name now names another file"
        );
        assert_eq!(
            (
                held.refusals(HeldLowerRefusal::NameReplaced),
                held.refusals(HeldLowerRefusal::NameGone),
                held.refusals(HeldLowerRefusal::NotWritable),
            ),
            (2, 0, 0),
            "x86={x86}: the fsetxattr EROFS was not counted under its reason"
        );
        let mut query = b"/usr/lib/held".to_vec();
        query.extend_from_slice(b"\0user.fdmeta\0");
        let (rc, _) = held.fixture.result(
            Some(&held.authority),
            record(
                held.fixture.table,
                HostFileOp::GetXattr,
                FDCWD,
                [0; 4],
                &query,
                16,
            ),
        );
        assert_eq!(
            rc,
            -i64::from(LINUX_ENODATA.get()),
            "x86={x86}: fsetxattr of the held fd set the replacement's attribute"
        );
        assert_eq!(
            held.fixture
                .venue_contents(&held.authority, b"/usr/lib/held"),
            b"\x7fELF-other",
            "x86={x86}: the name no longer names the replacement"
        );
        assert_eq!(
            held.fstat(fd),
            (0, held_ino, held_mode),
            "x86={x86}: the held fd moved off its file"
        );
        held.assert_lower_unchanged();
    }

    #[test]
    fn fd_metadata_after_rename_over_never_touches_the_replacement_arm() {
        fd_metadata_after_rename_over_never_touches_the_replacement(false);
    }

    #[test]
    fn fd_metadata_after_rename_over_never_touches_the_replacement_x86() {
        fd_metadata_after_rename_over_never_touches_the_replacement(true);
    }

    /// #3963 round 2 (director ruling): `fchown(fd)` of a held lower file
    /// clears the set-ID bits of the file the descriptor HOLDS, through the
    /// verified descriptor. Two live threads: thread A's `fchown` pauses
    /// after verifying the copied-up file, the main thread renames another
    /// set-user-ID file over the name, then A resumes. The replacement keeps
    /// its set-user-ID bit, the held fd loses both set-ID bits, and the
    /// lower is untouched. Red with the cleanup re-resolving the name
    /// (`clear_setid_on_chown(path)`): it cleared the replacement's bit and
    /// left the held file's.
    fn fchown_setid_cleanup_follows_the_held_file_across_a_rename(x86: bool) {
        let held = HeldLower::with_modes(x86, &["setid", "swap"], Some(&[0o6755, 0o4755]));
        let fd = held.open(b"/usr/lib/setid");
        let (_, held_ino, held_mode) = held.fstat(fd);
        assert_eq!(held_mode, 0o106_755, "x86={x86}: the held fixture mode");
        let (swap_ino, swap_mode) = held.stat(b"/usr/lib/swap");
        assert_eq!(
            swap_mode, 0o104_755,
            "x86={x86}: the replacement fixture mode"
        );
        let (paused_tx, paused_rx) = std::sync::mpsc::channel::<()>();
        let (resume_tx, resume_rx) = std::sync::mpsc::channel::<()>();
        let chown = std::thread::scope(|scope| {
            let chowning = scope.spawn(|| {
                crate::dispatch::fs::test_pause::HELD_LOWER_VERIFIED.arm(Box::new(move || {
                    paused_tx.send(()).unwrap();
                    resume_rx.recv().unwrap();
                }));
                held.call(FCHOWN, [fd as u64, 0x8001_2345, 0x4003_6789, 0, 0, 0], &[])
            });
            paused_rx.recv().unwrap();
            let renamed = held.call(
                RENAMEAT,
                [FDCWD as u64, 0, FDCWD as u64, 0, 0, 0],
                &[(1, b"/usr/lib/swap\0"), (3, b"/usr/lib/setid\0")],
            );
            resume_tx.send(()).unwrap();
            (renamed, chowning.join().unwrap())
        });
        assert_eq!(
            chown,
            (0, 0),
            "x86={x86}: (rename-over, fchown) during the verified window"
        );
        assert_eq!(
            held.stat(b"/usr/lib/setid"),
            (swap_ino, 0o104_755),
            "x86={x86}: fchown of the held fd changed the replacement's set-ID bits"
        );
        assert_eq!(
            held.fstat(fd),
            (0, held_ino, 0o100_755),
            "x86={x86}: fchown of the held fd left its set-ID bits"
        );
        held.assert_lower_unchanged();
    }

    #[test]
    fn fchown_setid_cleanup_follows_the_held_file_across_a_rename_arm() {
        fchown_setid_cleanup_follows_the_held_file_across_a_rename(false);
    }

    #[test]
    fn fchown_setid_cleanup_follows_the_held_file_across_a_rename_x86() {
        fchown_setid_cleanup_follows_the_held_file_across_a_rename(true);
    }

    /// #3963 round 2 (director ruling): the fd setters are strict. A host
    /// refusal of the mode write, stale-override removal, owner write, or
    /// chown set-ID cleanup on the verified copy of a held lower file (an
    /// injected `EDQUOT`, armed only once the copy is verified so it hits the
    /// setter, not the copy-up) answers the Linux errno, publishes nothing
    /// (the held fd still reports the lower), and counts no held-lower
    /// refusal. Red with any setter's result discarded: the call answered 0.
    fn held_lower_setter_failure_is_its_linux_errno(x86: bool) {
        use carrick_vfs::fs_backend::host::test_copy_up_fault::{self, Step};
        let held =
            HeldLower::with_modes(x86, &["refused", "refused-setid"], Some(&[0o644, 0o4440]));
        let fd = held.open(b"/usr/lib/refused");
        let before = held.fstat(fd);
        assert_eq!(before.2, 0o100_644, "x86={x86}: the fixture mode");
        let setid_fd = held.open(b"/usr/lib/refused-setid");
        let setid_before = held.fstat(setid_fd);
        assert_eq!(
            setid_before.2, 0o104_440,
            "x86={x86}: the set-ID fixture mode"
        );
        // 0o440 lacks owner read-write (guest-mode xattr write); 0o600 keeps
        // owner read-write (stale guest-mode override removal); owner always
        // writes xattrs; chown on 0o4440 clears setuid to 0o0440 (mode xattr
        // write inside `fclear_setid_on_chown`).
        for (label, target_fd, expected_before, step, numbers, args) in [
            (
                "fchmod-xattr-write",
                fd,
                before,
                Step::ModeXattr,
                FCHMOD,
                [fd as u64, 0o440, 0, 0, 0, 0],
            ),
            (
                "fchmod-override-remove",
                fd,
                before,
                Step::ModeXattr,
                FCHMOD,
                [fd as u64, 0o600, 0, 0, 0, 0],
            ),
            (
                "fchown-owner-write",
                fd,
                before,
                Step::OwnerXattr,
                FCHOWN,
                [fd as u64, 0x8001_2345, 0x4003_6789, 0, 0, 0],
            ),
            (
                "fchown-setid-cleanup",
                setid_fd,
                setid_before,
                Step::ModeXattr,
                FCHOWN,
                [setid_fd as u64, 0x8001_2345, 0x4003_6789, 0, 0, 0],
            ),
        ] {
            crate::dispatch::fs::test_pause::HELD_LOWER_VERIFIED.arm(Box::new(move || {
                test_copy_up_fault::fail_next(step, libc::EDQUOT);
            }));
            let rc = held.call(numbers, args, &[]);
            let consumed = !test_copy_up_fault::armed();
            test_copy_up_fault::disarm();
            assert!(
                consumed,
                "x86={x86}: {label} ({step:?}): the injected fault never fired"
            );
            assert_eq!(
                rc,
                -i64::from(crate::linux_abi::LINUX_EDQUOT.get()),
                "x86={x86}: {label} ({step:?}): a refused setter on the verified copy"
            );
            assert_eq!(
                held.fstat(target_fd),
                expected_before,
                "x86={x86}: {label} ({step:?}): a failed setter published the re-target"
            );
        }
        for reason in [
            crate::dispatch::fs::state::HeldLowerRefusal::NameGone,
            crate::dispatch::fs::state::HeldLowerRefusal::NotWritable,
            crate::dispatch::fs::state::HeldLowerRefusal::NameReplaced,
        ] {
            assert_eq!(held.refusals(reason), 0, "x86={x86}: {reason:?}");
        }
        held.assert_lower_unchanged();
    }

    #[test]
    fn held_lower_setter_failure_is_its_linux_errno_arm() {
        held_lower_setter_failure_is_its_linux_errno(false);
    }

    #[test]
    fn held_lower_setter_failure_is_its_linux_errno_x86() {
        held_lower_setter_failure_is_its_linux_errno(true);
    }

    /// #3963 review P0 6: `fsetxattr(fd)` on a lower description moves the
    /// description onto the copied-up file, as the other fd setters do: a
    /// later `chmod(path)` is then visible through `fstat(fd)` (Linux keeps
    /// one inode across copy-up). Red with the descriptor branch routed by
    /// path: the description still held the lower fd and reported 0644.
    fn fsetxattr_moves_a_lower_description_to_the_copy(x86: bool) {
        let held = HeldLower::new(x86, &["xattr"]);
        let fd = held.open(b"/usr/lib/xattr");
        let (_, ino, _) = held.fstat(fd);
        assert_eq!(
            held.call(
                FSETXATTR,
                [fd as u64, 0, 0, 2, 0, 0],
                &[(1, b"user.fdmeta\0"), (2, b"v1")],
            ),
            0,
            "x86={x86}: fsetxattr"
        );
        assert_eq!(
            held.call(
                FCHMODAT,
                [FDCWD as u64, 0, 0o600, 0, 0, 0],
                &[(1, b"/usr/lib/xattr\0")],
            ),
            0,
            "x86={x86}: chmod(path)"
        );
        assert_eq!(
            held.fstat(fd),
            (0, ino, 0o100_600),
            "x86={x86}: fstat(fd) after fsetxattr(fd) and chmod(path)"
        );
        held.assert_lower_unchanged();
    }

    #[test]
    fn fsetxattr_moves_a_lower_description_to_the_copy_arm() {
        fsetxattr_moves_a_lower_description_to_the_copy(false);
    }

    #[test]
    fn fsetxattr_moves_a_lower_description_to_the_copy_x86() {
        fsetxattr_moves_a_lower_description_to_the_copy(true);
    }

    /// #3963 review P0 3: a re-targeted description keeps its guest inode
    /// after its name is unlinked (which drops the upper-to-lower origin
    /// map). Red on the pre-round-2 head: `fstat(fd)` then reported the
    /// upper's host inode.
    fn retargeted_fd_keeps_its_guest_inode_after_unlink(x86: bool) {
        let held = HeldLower::new(x86, &["pinned"]);
        let fd = held.open(b"/usr/lib/pinned");
        let (_, ino, _) = held.fstat(fd);
        assert_eq!(held.call(FCHMOD, [fd as u64, 0o600, 0, 0, 0, 0], &[]), 0);
        assert_eq!(held.fstat(fd), (0, ino, 0o100_600), "x86={x86}");
        assert_eq!(
            held.call(
                UNLINKAT,
                [FDCWD as u64, 0, 0, 0, 0, 0],
                &[(1, b"/usr/lib/pinned\0")]
            ),
            0,
            "x86={x86}: unlink"
        );
        assert_eq!(
            held.fstat(fd),
            (0, ino, 0o100_600),
            "x86={x86}: the held fd's guest inode after unlink"
        );
        held.assert_lower_unchanged();
    }

    /// #3963 interim (director answer 1): an fd metadata call on a held
    /// lower file whose name was unlinked answers `EROFS`, counted as the
    /// named `NameGone` refusal (Linux copies the held file up anonymously;
    /// that retires this divergence). Nothing is written: the lower and the
    /// held fd's metadata are unchanged and no upper file appears.
    fn fd_metadata_after_unlink_is_a_counted_refusal(x86: bool) {
        use crate::dispatch::fs::state::HeldLowerRefusal;
        let held = HeldLower::new(x86, &["gone"]);
        let fd = held.open(b"/usr/lib/gone");
        let before = held.fstat(fd);
        assert_eq!(
            held.call(
                UNLINKAT,
                [FDCWD as u64, 0, 0, 0, 0, 0],
                &[(1, b"/usr/lib/gone\0")]
            ),
            0,
            "x86={x86}: unlink"
        );
        assert_eq!(held.refusals(HeldLowerRefusal::NameGone), 0);
        assert_eq!(
            held.call(FCHMOD, [fd as u64, 0o600, 0, 0, 0, 0], &[]),
            -i64::from(LINUX_EROFS.get()),
            "x86={x86}: fchmod of a held lower file whose name is gone"
        );
        assert_eq!(
            (
                held.refusals(HeldLowerRefusal::NameGone),
                held.refusals(HeldLowerRefusal::NameReplaced),
                held.refusals(HeldLowerRefusal::NotWritable),
            ),
            (1, 0, 0),
            "x86={x86}: the EROFS was not counted as a NameGone refusal"
        );
        assert_eq!(held.fstat(fd), before, "x86={x86}: the held fd changed");
        assert!(
            !held
                .fixture
                ._upper
                .as_ref()
                .unwrap()
                .path()
                .join("usr/lib/gone")
                .exists(),
            "x86={x86}: the refused call copied the gone name up"
        );
        held.assert_lower_unchanged();
    }

    #[test]
    fn fd_metadata_after_unlink_is_a_counted_refusal_arm() {
        fd_metadata_after_unlink_is_a_counted_refusal(false);
    }

    #[test]
    fn fd_metadata_after_unlink_is_a_counted_refusal_x86() {
        fd_metadata_after_unlink_is_a_counted_refusal(true);
    }

    #[test]
    fn retargeted_fd_keeps_its_guest_inode_after_unlink_arm() {
        retargeted_fd_keeps_its_guest_inode_after_unlink(false);
    }

    #[test]
    fn retargeted_fd_keeps_its_guest_inode_after_unlink_x86() {
        retargeted_fd_keeps_its_guest_inode_after_unlink(true);
    }

    /// #3963 review P0 5: a lower description's `fchmod`/`fchown` whose
    /// copy-up fails reports the failure, never success with the change
    /// unapplied. The upper's `usr/lib` is made read-only so the copy-up
    /// cannot publish. Red on the pre-round-2 head: both answered 0.
    fn failed_lower_copy_up_reports_its_errno(x86: bool) {
        use std::os::unix::fs::PermissionsExt as _;
        let held = HeldLower::new(x86, &["sealed"]);
        let fd = held.open(b"/usr/lib/sealed");
        let (_, ino, mode) = held.fstat(fd);
        let upper_lib = held.fixture._upper.as_ref().unwrap().path().join("usr/lib");
        std::fs::create_dir_all(&upper_lib).unwrap();
        std::fs::set_permissions(&upper_lib, std::fs::Permissions::from_mode(0o555)).unwrap();
        let chmod = held.call(FCHMOD, [fd as u64, 0o600, 0, 0, 0, 0], &[]);
        let chown = held.call(FCHOWN, [fd as u64, 0x8001_2345, 0x4003_6789, 0, 0, 0], &[]);
        std::fs::set_permissions(&upper_lib, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            chmod < 0,
            "x86={x86}: fchmod answered {chmod} with no copy-up"
        );
        assert!(
            chown < 0,
            "x86={x86}: fchown answered {chown} with no copy-up"
        );
        assert_eq!(held.fstat(fd), (0, ino, mode), "x86={x86}");
        // A copy-up failure is the host's errno, not a held-lower refusal.
        for reason in [
            crate::dispatch::fs::state::HeldLowerRefusal::NameGone,
            crate::dispatch::fs::state::HeldLowerRefusal::NotWritable,
            crate::dispatch::fs::state::HeldLowerRefusal::NameReplaced,
        ] {
            assert_eq!(held.refusals(reason), 0, "x86={x86}: {reason:?}");
        }
        held.assert_lower_unchanged();
    }

    #[test]
    fn failed_lower_copy_up_reports_its_errno_arm() {
        failed_lower_copy_up_reports_its_errno(false);
    }

    #[test]
    fn failed_lower_copy_up_reports_its_errno_x86() {
        failed_lower_copy_up_reports_its_errno(true);
    }

    /// #3963 review P0 2, two live threads: one thread's `fstat(fd)` has
    /// taken its raw view of the lower descriptor when a second thread's
    /// `fchmod(fd)` re-targets the description and then opens more files
    /// (which reuse any freed fd number). The in-flight `fstat` must still
    /// report the held lower file, never another file's inode or an error.
    /// Red on the pre-round-2 head: the swap closed the borrowed lower fd
    /// and the stat read a decoy that reused its number.
    fn fstat_in_flight_across_a_retarget_keeps_the_held_file(x86: bool) {
        let held = HeldLower::new(x86, &["swapped", "decoy"]);
        let fd = held.open(b"/usr/lib/swapped");
        let (_, ino, mode) = held.fstat(fd);
        let (decoy_ino, _) = held.stat(b"/usr/lib/decoy");
        let (paused_tx, paused_rx) = std::sync::mpsc::channel::<()>();
        let (resume_tx, resume_rx) = std::sync::mpsc::channel::<()>();
        let in_flight = std::thread::scope(|scope| {
            let statting = scope.spawn(|| {
                crate::dispatch::fs::test_pause::HOST_FSTAT.arm(Box::new(move || {
                    paused_tx.send(()).unwrap();
                    resume_rx.recv().unwrap();
                }));
                held.fstat(fd)
            });
            paused_rx.recv().unwrap();
            assert_eq!(
                held.call(FCHMOD, [fd as u64, 0o600, 0, 0, 0, 0], &[]),
                0,
                "x86={x86}: fchmod during an in-flight fstat"
            );
            let decoys: Vec<i64> = (0..16).map(|_| held.open(b"/usr/lib/decoy")).collect();
            resume_tx.send(()).unwrap();
            let in_flight = statting.join().unwrap();
            drop(decoys);
            in_flight
        });
        assert_ne!(
            in_flight.1, decoy_ino,
            "x86={x86}: the in-flight fstat read a decoy"
        );
        assert_eq!(
            in_flight,
            (0, ino, mode),
            "x86={x86}: the in-flight fstat lost the held file"
        );
        assert_eq!(
            held.fstat(fd),
            (0, ino, 0o100_600),
            "x86={x86}: after the swap"
        );
        held.assert_lower_unchanged();
    }

    #[test]
    fn fstat_in_flight_across_a_retarget_keeps_the_held_file_arm() {
        fstat_in_flight_across_a_retarget_keeps_the_held_file(false);
    }

    #[test]
    fn fstat_in_flight_across_a_retarget_keeps_the_held_file_x86() {
        fstat_in_flight_across_a_retarget_keeps_the_held_file(true);
    }

    /// Two callers observed one lower description. The first is stopped
    /// before its own snapshot while the other publishes the upper; both
    /// metadata operations must complete, with the resumed caller's mode
    /// visible on the held description and the lower unchanged.
    fn concurrent_fchmod_after_lower_retarget(x86: bool) {
        let held = HeldLower::new(x86, &["racing"]);
        let fd = held.open(b"/usr/lib/racing");
        let (paused_tx, paused_rx) = std::sync::mpsc::channel::<()>();
        let (resume_tx, resume_rx) = std::sync::mpsc::channel::<()>();
        std::thread::scope(|scope| {
            let first = scope.spawn(|| {
                crate::dispatch::fs::test_pause::HELD_LOWER_BEFORE_SNAPSHOT.arm(Box::new(
                    move || {
                        paused_tx.send(()).unwrap();
                        resume_rx.recv().unwrap();
                    },
                ));
                held.call(FCHMOD, [fd as u64, 0o640, 0, 0, 0, 0], &[])
            });
            paused_rx.recv().unwrap();
            assert_eq!(held.call(FCHMOD, [fd as u64, 0o600, 0, 0, 0, 0], &[]), 0);
            assert_eq!(
                held.fstat(fd).2 & 0o7777,
                0o600,
                "x86={x86}: first fchmod did not apply before the peer resumed",
            );
            resume_tx.send(()).unwrap();
            assert_eq!(first.join().unwrap(), 0, "x86={x86}: racing fchmod");
        });
        assert_eq!(held.fstat(fd).2 & 0o7777, 0o640);
        held.assert_lower_unchanged();
    }

    #[test]
    fn concurrent_fchmod_after_lower_retarget_arm() {
        concurrent_fchmod_after_lower_retarget(false);
    }

    #[test]
    fn concurrent_fchmod_after_lower_retarget_x86() {
        concurrent_fchmod_after_lower_retarget(true);
    }

    /// Every staged copy left in `upper`: a staging file in the guest
    /// namespace (the pre-#3615-round-2 `.carrick-copyup.*` name) or any file
    /// in the Carrick work directory other than its sweep and mount locks.
    fn copy_up_staging_residue(upper: &std::path::Path) -> Vec<std::path::PathBuf> {
        let mut found = Vec::new();
        let mut dirs = vec![upper.to_path_buf()];
        while let Some(dir) = dirs.pop() {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let entry = entry.unwrap();
                let name = entry.file_name().to_string_lossy().into_owned();
                let in_work = entry
                    .path()
                    .strip_prefix(upper)
                    .unwrap()
                    .starts_with(COPY_UP_WORK_DIR);
                if entry.file_type().unwrap().is_dir() {
                    dirs.push(entry.path());
                } else if name.starts_with(".carrick-copyup")
                    || (in_work
                        && !matches!(name.as_str(), ".carrick.lock" | ".carrick.sweep.lock"))
                {
                    found.push(entry.path());
                }
            }
        }
        found
    }

    /// The Carrick-owned copy-up work directory's host name in the upper root.
    /// Spelled here, not imported, so the witnesses also run on a head
    /// without it.
    const COPY_UP_WORK_DIR: &str = "\u{EE00}carrick-work";

    /// Guest names in one `getdents64` record buffer.
    fn dirent_raw_names(bytes: &[u8]) -> Vec<Vec<u8>> {
        let mut names = Vec::new();
        let mut at = 0;
        while at + 19 <= bytes.len() {
            let reclen = u16::from_le_bytes([bytes[at + 16], bytes[at + 17]]) as usize;
            assert!(reclen >= 19, "dirent record length {reclen}");
            let name = &bytes[at + 19..at + reclen];
            // Trim the record's NUL padding only: a leaked internal name
            // decoded with a leading NUL byte must still show.
            let end = name
                .iter()
                .rposition(|b| *b != 0)
                .map_or(0, |last| last + 1);
            names.push(name[..end].to_vec());
            at += reclen;
        }
        names
    }

    impl Fixture {
        /// The guest names `getdents64` lists for directory `path`.
        fn venue_list(&self, authority: &CallerAccess, path: &[u8]) -> Vec<Vec<u8>> {
            let fd = self.venue_open(authority, path, carrick_abi::LINUX_O_DIRECTORY, 0);
            assert!(
                fd >= 0,
                "open dir {:?}: {fd}",
                String::from_utf8_lossy(path)
            );
            let mut names = Vec::new();
            loop {
                let (n, bytes) = self.result(
                    None,
                    record(
                        self.table,
                        HostFileOp::Getdents64,
                        fd as i32,
                        [0; 4],
                        &[],
                        4096,
                    ),
                );
                assert!(n >= 0, "getdents64: {n}");
                if n == 0 {
                    break;
                }
                names.extend(dirent_raw_names(&bytes[..n as usize]));
            }
            names
        }
    }

    /// A native fork child whose `--fs host` upper is attached to the
    /// existing directory `upper` with `HostFsBackend::attach`, as a second
    /// guest (`carrick exec`) shares a running container's upper.
    fn attached_mutation_child(upper: &std::path::Path) -> Fixture {
        let lower = rootfs();
        let rootfs = carrick_vfs::rootfs::RootFs::from_immutable_host_dir(lower.path()).unwrap();
        let mut dispatcher = SyscallDispatcher::with_rootfs(rootfs);
        dispatcher.set_fs_backend(Box::new(
            carrick_vfs::fs_backend::HostFsBackend::attach(upper, Arc::default()).unwrap(),
        ));
        fork_child_of(fixture_with(dispatcher, Some(lower)))
    }

    /// #3615 (round 2, P0-2/P0-3): two live guests share one upper, as a
    /// container and a `carrick exec` into it do, and copy up the same lower
    /// file at once. Guest A (aarch64, or x86 when `a_x86`) opens it
    /// `O_RDWR|O_APPEND`; with its copy fully staged and about to publish,
    /// guest B (the other ISA) lists `/`, then opens the same file, which
    /// copies it up and publishes first, and writes `BBBB` over its first
    /// bytes. A then publishes. The witness: B's listing shows no staging
    /// entry; A's publish does not replace B's (B's bytes survive); A's write
    /// appends to the one published upper; no staged copy is left.
    fn two_guests_copy_up_publish_once(a_x86: bool) {
        use carrick_vfs::fs_backend::host::test_copy_up_fault;
        use std::sync::mpsc;
        const LOWER: &[u8] = b"\x7fELF-libc-bytes";
        const SRC: &[u8] = b"/usr/lib/libc.so.6";
        const BOUND: std::time::Duration = std::time::Duration::from_secs(60);
        fn open(fixture: &Fixture, auth: &CallerAccess, x86: bool, flags: u64) -> i64 {
            if x86 {
                fixture.child_call_x86(auth, 257, [FDCWD as u64, 0, flags, 0, 0, 0], &[(1, SRC)])
            } else {
                fixture.child_call(auth, 56, [FDCWD as u64, 0, flags, 0, 0, 0], &[(1, SRC)])
            }
        }
        let upper = tempfile::tempdir().unwrap();
        let rdwr = carrick_abi::LINUX_O_RDWR;
        // Guest B: its own dispatcher and attached upper, on its own thread.
        let (go_tx, go_rx) = mpsc::channel::<()>();
        let (done_tx, done_rx) = mpsc::channel::<Vec<Vec<u8>>>();
        let (end_tx, end_rx) = mpsc::channel::<()>();
        let (contents_tx, contents_rx) = mpsc::channel::<Vec<u8>>();
        let b_upper = upper.path().to_path_buf();
        let guest_b = std::thread::spawn(move || {
            let b = attached_mutation_child(&b_upper);
            let b_auth = authority_of(&b.dispatcher).in_cwd("/");
            go_rx
                .recv_timeout(BOUND)
                .expect("guest A reached its publish step");
            let listing = b.venue_list(&b_auth, b"/");
            let fd = open(&b, &b_auth, !a_x86, rdwr);
            assert!(fd >= 0, "guest B's copy-up open: {fd}");
            assert_eq!(b.venue_write(fd, b"BBBB"), 4, "guest B's write");
            done_tx.send(listing).unwrap();
            end_rx.recv_timeout(BOUND).expect("guest A finished");
            contents_tx.send(b.venue_contents(&b_auth, SRC)).unwrap();
        });
        let a = attached_mutation_child(upper.path());
        let a_auth = authority_of(&a.dispatcher).in_cwd("/");
        let (listing_tx, listing_rx) = mpsc::channel::<Vec<Vec<u8>>>();
        test_copy_up_fault::on_next_publish(move || {
            go_tx.send(()).unwrap();
            let listing = done_rx
                .recv_timeout(BOUND)
                .expect("guest B published first");
            listing_tx.send(listing).unwrap();
        });
        let a_fd = open(&a, &a_auth, a_x86, rdwr | carrick_abi::LINUX_O_APPEND);
        let listing = listing_rx
            .try_recv()
            .expect("guest A's copy-up reached its publish step");
        assert!(a_fd >= 0, "guest A's copy-up open: {a_fd}");
        assert_eq!(a.venue_write(a_fd, b"AAAA"), 4, "guest A's write");
        end_tx.send(()).unwrap();
        let b_contents = contents_rx
            .recv_timeout(BOUND)
            .expect("guest B's read-back");
        guest_b.join().unwrap();
        let mut want = b"BBBB".to_vec();
        want.extend_from_slice(&LOWER[4..]);
        want.extend_from_slice(b"AAAA");
        assert_eq!(
            String::from_utf8_lossy(&b_contents),
            String::from_utf8_lossy(&want),
            "guest B sees one upper carrying both guests' writes"
        );
        assert_eq!(
            String::from_utf8_lossy(&a.venue_contents(&a_auth, SRC)),
            String::from_utf8_lossy(&want),
            "guest A sees the same upper"
        );
        let leaked: Vec<String> = listing
            .iter()
            .map(|name| String::from_utf8_lossy(name).into_owned())
            .filter(|name| name.contains("carrick"))
            .collect();
        assert_eq!(
            leaked,
            Vec::<String>::new(),
            "a concurrent guest listing of / saw copy-up staging"
        );
        assert_eq!(
            copy_up_staging_residue(upper.path()),
            Vec::<std::path::PathBuf>::new()
        );
    }

    /// #3748 review P0-1: a guest `fchownat` or `fchmodat` (to a mode without
    /// owner read-write, kept in the guest-mode xattr) on a `--fs host` upper
    /// file answers the host errno of the refused `fsetxattr`, through the
    /// production native venue: never success with the metadata lost. (A
    /// path `utimensat` stays deliberately best-effort in the dispatcher,
    /// `fs/attr.rs`; the backend's `set_times` errno is witnessed in
    /// `carrick-vfs`.)
    fn upper_metadata_setters_answer_host_errno(x86: bool) {
        use carrick_vfs::fs_backend::host::test_copy_up_fault::{self, Step};
        let fixture = mutation_child(Upper::Host);
        let authority = authority_of(&fixture.dispatcher).in_cwd("/");
        const PATH: &[u8] = b"/tmp/meta";
        let create = carrick_abi::LINUX_O_RDWR | carrick_abi::LINUX_O_CREAT;
        assert!(fixture.venue_open(&authority, PATH, create, 0o644) >= 0);
        let times = {
            let mut bytes = Vec::new();
            for (sec, nsec) in [(100i64, 123i64), (200, 456)] {
                bytes.extend_from_slice(&sec.to_le_bytes());
                bytes.extend_from_slice(&nsec.to_le_bytes());
            }
            bytes
        };
        let call = |op: Step| -> i64 {
            let at = FDCWD as u64;
            match (op, x86) {
                (Step::OwnerXattr, false) => fixture.child_call(
                    &authority,
                    54,
                    [at, 0, 0x8001_2345, 0x4003_6789, 0, 0],
                    &[(1, PATH)],
                ),
                (Step::OwnerXattr, true) => fixture.child_call_x86(
                    &authority,
                    260,
                    [at, 0, 0x8001_2345, 0x4003_6789, 0, 0],
                    &[(1, PATH)],
                ),
                (Step::ModeXattr, false) => {
                    fixture.child_call(&authority, 53, [at, 0, 0o444, 0, 0, 0], &[(1, PATH)])
                }
                (Step::ModeXattr, true) => {
                    fixture.child_call_x86(&authority, 268, [at, 0, 0o444, 0, 0, 0], &[(1, PATH)])
                }
                (Step::Times, false) => fixture.child_call(
                    &authority,
                    88,
                    [at, 0, 0, 0, 0, 0],
                    &[(1, PATH), (2, &times)],
                ),
                (Step::Times, true) => fixture.child_call_x86(
                    &authority,
                    280,
                    [at, 0, 0, 0, 0, 0],
                    &[(1, PATH), (2, &times)],
                ),
                (other, _) => unreachable!("{other:?}"),
            }
        };
        // (host step, host errno, the Linux errno the guest sees)
        for (step, errno, linux) in [
            (Step::OwnerXattr, libc::EIO, 5),
            (Step::ModeXattr, libc::ENOSPC, 28),
        ] {
            test_copy_up_fault::fail_next(step, errno);
            let rc = call(step);
            let consumed = !test_copy_up_fault::armed();
            test_copy_up_fault::disarm();
            assert!(consumed, "x86={x86}: {step:?} never reached its host call");
            assert_eq!(rc, -linux, "x86={x86}: {step:?} answers the host errno");
            assert_eq!(call(step), 0, "x86={x86}: {step:?} without the fault");
        }
    }

    #[test]
    fn native_upper_metadata_setters_answer_host_errno() {
        upper_metadata_setters_answer_host_errno(false);
    }

    #[test]
    fn native_x86_upper_metadata_setters_answer_host_errno() {
        upper_metadata_setters_answer_host_errno(true);
    }

    /// #3748 fix round: the root metadata-xattr marker is Carrick's own
    /// bookkeeping. When the host refuses its stamp (EACCES, as on a host
    /// `/` the carrier cannot write), the guest's `fchownat` and `fchmodat`
    /// answer only their own host calls: 0, through the production decode
    /// and venue of each ISA.
    fn upper_metadata_setters_ignore_a_refused_root_marker(x86: bool) {
        use carrick_vfs::fs_backend::host::test_copy_up_fault::{self, Step};
        let fixture = mutation_child(Upper::Host);
        let authority = authority_of(&fixture.dispatcher).in_cwd("/");
        const PATH: &[u8] = b"/tmp/meta";
        let create = carrick_abi::LINUX_O_RDWR | carrick_abi::LINUX_O_CREAT;
        assert!(fixture.venue_open(&authority, PATH, create, 0o644) >= 0);
        let at = FDCWD as u64;
        let chown = [at, 0, 0x8001_2345, 0x4003_6789, 0, 0];
        let chmod = [at, 0, 0o444, 0, 0, 0];
        for (name, native, canonical, args) in
            [("fchownat", 260, 54, chown), ("fchmodat", 268, 53, chmod)]
        {
            test_copy_up_fault::fail_next(Step::MetaRootMarker, libc::EACCES);
            let rc = if x86 {
                fixture.child_call_x86(&authority, native, args, &[(1, PATH)])
            } else {
                fixture.child_call(&authority, canonical, args, &[(1, PATH)])
            };
            let consumed = !test_copy_up_fault::armed();
            test_copy_up_fault::disarm();
            assert!(consumed, "x86={x86}: {name} never stamped the root marker");
            assert_eq!(rc, 0, "x86={x86}: {name} answers its own host call");
        }
    }

    #[test]
    fn native_upper_metadata_setters_ignore_a_refused_root_marker() {
        upper_metadata_setters_ignore_a_refused_root_marker(false);
    }

    #[test]
    fn native_x86_upper_metadata_setters_ignore_a_refused_root_marker() {
        upper_metadata_setters_ignore_a_refused_root_marker(true);
    }

    /// [`two_guests_copy_up_publish_once`]: A is an aarch64 fork child, B an
    /// x86_64 one.
    #[test]
    fn native_two_guests_sharing_an_upper_copy_up_publish_once() {
        two_guests_copy_up_publish_once(false);
    }

    /// [`two_guests_copy_up_publish_once`]: A is an x86_64 fork child, B an
    /// aarch64 one.
    #[test]
    fn native_x86_two_guests_sharing_an_upper_copy_up_publish_once() {
        two_guests_copy_up_publish_once(true);
    }

    /// #3615 (round 2, P0-2): the copy-up work directory is outside the guest
    /// namespace by construction. A guest creates every spelling that could
    /// reach it: the UTF-8 bytes of its host name, and its name without the
    /// escape scalar. Each is an ordinary guest file; a copy-up then still
    /// succeeds, and the guest listing of `/` shows the guest's two files
    /// and no work directory.
    fn copy_up_work_dir_outside_guest_namespace(x86: bool) {
        const SRC: &[u8] = b"/usr/lib/libc.so.6";
        let upper = tempfile::tempdir().unwrap();
        let fixture = attached_mutation_child(upper.path());
        let auth = authority_of(&fixture.dispatcher).in_cwd("/");
        let lookalike = format!("/{COPY_UP_WORK_DIR}");
        let plain = format!("/{}", COPY_UP_WORK_DIR.trim_start_matches('\u{EE00}'));
        let create =
            carrick_abi::LINUX_O_RDWR | carrick_abi::LINUX_O_CREAT | carrick_abi::LINUX_O_EXCL;
        for name in [&lookalike, &plain] {
            let fd = fixture.venue_open(&auth, name.as_bytes(), create, 0o644);
            assert!(fd >= 0, "guest create {name:?}: {fd}");
            assert_eq!(fixture.venue_write(fd, b"guest"), 5);
        }
        let rc = if x86 {
            fixture.child_call_x86(
                &auth,
                257,
                [FDCWD as u64, 0, carrick_abi::LINUX_O_RDWR, 0, 0, 0],
                &[(1, SRC)],
            )
        } else {
            fixture.child_call(
                &auth,
                56,
                [FDCWD as u64, 0, carrick_abi::LINUX_O_RDWR, 0, 0, 0],
                &[(1, SRC)],
            )
        };
        assert!(rc >= 0, "copy-up beside the guest's lookalikes: {rc}");
        for name in [&lookalike, &plain] {
            assert_eq!(fixture.venue_contents(&auth, name.as_bytes()), b"guest");
        }
        let mut listed: Vec<Vec<u8>> = fixture
            .venue_list(&auth, b"/")
            .into_iter()
            .filter(|name| name.windows(7).any(|w| w == b"carrick"))
            .collect();
        listed.sort();
        let mut want = vec![
            lookalike.as_bytes()[1..].to_vec(),
            plain.as_bytes()[1..].to_vec(),
        ];
        want.sort();
        assert_eq!(
            listed, want,
            "the guest lists its own files and no work directory"
        );
    }

    #[test]
    fn native_copy_up_work_dir_is_outside_the_guest_namespace() {
        copy_up_work_dir_outside_guest_namespace(false);
    }

    #[test]
    fn native_x86_copy_up_work_dir_is_outside_the_guest_namespace() {
        copy_up_work_dir_outside_guest_namespace(true);
    }

    /// #3748 round 4 (P0-2): an `AF_UNIX` `sun_path` is a guest path like
    /// any other, so it goes through the path codec. After a copy-up has
    /// made the work directory, a guest `bind` or `connect` to the work
    /// directory's UTF-8 spelling answers `ENOENT` and creates nothing in it;
    /// a guest directory of that spelling is the guest's own and takes the
    /// socket node. Driven through the dispatcher's `socket`/`bind`/`connect`
    /// with each ISA's syscall decode.
    fn unix_socket_path_stays_in_the_guest_namespace(x86: bool) {
        use carrick_abi::syscall::nr;
        const SRC: &[u8] = b"/usr/lib/libc.so.6";
        let upper = tempfile::tempdir().unwrap();
        let mut fixture = attached_mutation_child(upper.path());
        let auth = authority_of(&fixture.dispatcher).in_cwd("/");
        let open = [FDCWD as u64, 0, carrick_abi::LINUX_O_RDWR, 0, 0, 0];
        let copied = if x86 {
            fixture.child_call_x86(&auth, 257, open, &[(1, SRC)])
        } else {
            fixture.child_call(&auth, 56, open, &[(1, SRC)])
        };
        assert!(copied >= 0, "copy-up: {copied}");
        let work = upper.path().join(COPY_UP_WORK_DIR);
        let snapshot = || {
            let mut seen = Vec::new();
            let mut dirs = vec![work.clone()];
            while let Some(dir) = dirs.pop() {
                for entry in std::fs::read_dir(&dir).unwrap() {
                    let path = entry.unwrap().path();
                    if path.is_dir() {
                        dirs.push(path.clone());
                    }
                    seen.push(path);
                }
            }
            seen.sort();
            seen
        };
        let before = snapshot();
        assert!(!before.is_empty(), "the copy-up made its work directory");

        // (x86 native, canonical) numbers; each call is decoded as its ISA.
        let socket = (41, nr::SOCKET.raw() as u64);
        let bind = (49, nr::BIND.raw() as u64);
        let connect = (42, nr::CONNECT.raw() as u64);
        let call = |dispatcher: &mut SyscallDispatcher,
                    nrs: (u64, u64),
                    args: [u64; 6],
                    path: &[u8]| {
            const BASE: u64 = 0x4_0000;
            let mut memory = super::super::outcome::LinearMemory::new(BASE, vec![0u8; 0x1000]);
            memory.bytes[..2].copy_from_slice(&(libc::AF_UNIX as u16).to_ne_bytes());
            memory.bytes[2..2 + path.len()].copy_from_slice(path);
            let args = args.map(|arg| if arg == u64::MAX { BASE } else { arg });
            let (ordinal, args) = if x86 {
                let call = carrick_personality_linux::entry::decode_x86_64(nrs.0, args, 0);
                (call.canonical.0, call.args)
            } else {
                (nrs.1, args)
            };
            let context = dispatcher.capture_one_task_context().unwrap();
            match dispatcher
                .dispatch(
                    &context,
                    super::super::SyscallRequest::new(ordinal, crate::compat::SyscallArgs(args)),
                    &mut memory,
                    &crate::compat::CompatReporter::default(),
                )
                .unwrap()
            {
                DispatchOutcome::Returned { value } => value,
                DispatchOutcome::Errno { errno } => errno.guest_retval(),
                other => panic!("unexpected outcome {other:?}"),
            }
        };
        let stream = [libc::AF_UNIX as u64, 1, 0, 0, 0, 0];
        let len = |path: &[u8]| 2 + path.len() as u64 + 1;
        let probe = format!("/{COPY_UP_WORK_DIR}/probe.sock");
        let lock = format!("/{COPY_UP_WORK_DIR}/.carrick.sweep.lock");
        for (name, target) in [("bind", &probe), ("bind", &lock), ("connect", &lock)] {
            let fd = call(&mut fixture.dispatcher, socket, stream, b"");
            assert!(fd >= 0, "x86={x86}: socket: {fd}");
            let path = target.as_bytes();
            let nrs = if name == "bind" { bind } else { connect };
            let rc = call(
                &mut fixture.dispatcher,
                nrs,
                [fd as u64, u64::MAX, len(path), 0, 0, 0],
                path,
            );
            assert_eq!(rc, -2, "x86={x86}: {name} {target:?} answers ENOENT");
        }
        assert_eq!(
            snapshot(),
            before,
            "x86={x86}: nothing in the work directory"
        );

        // The guest's own directory of that spelling takes the node.
        let dir = format!("/{COPY_UP_WORK_DIR}");
        let mkdir = [FDCWD as u64, 0, 0o755, 0, 0, 0];
        let made = if x86 {
            fixture.child_call_x86(&auth, 258, mkdir, &[(1, dir.as_bytes())])
        } else {
            fixture.child_call(&auth, 34, mkdir, &[(1, dir.as_bytes())])
        };
        assert_eq!(made, 0, "x86={x86}: the guest's lookalike directory");
        // The host node is a hash of `sun_path` in a process-wide directory:
        // one name per ISA, so the two witnesses can run at once.
        let own = format!("{dir}/probe-x86-{x86}.sock");
        let fd = call(&mut fixture.dispatcher, socket, stream, b"");
        let rc = call(
            &mut fixture.dispatcher,
            bind,
            [fd as u64, u64::MAX, len(own.as_bytes()), 0, 0, 0],
            own.as_bytes(),
        );
        assert_eq!(rc, 0, "x86={x86}: bind in the guest's own directory");
        let guest_dir = carrick_vfs::pathcodec::encode_bytes(COPY_UP_WORK_DIR.as_bytes());
        assert!(
            upper
                .path()
                .join(guest_dir)
                .join(format!("probe-x86-{x86}.sock"))
                .exists(),
            "x86={x86}: the node is in the guest's directory"
        );
        assert_eq!(
            snapshot(),
            before,
            "x86={x86}: and not in the work directory"
        );
    }

    /// #3748 round 4 (P0-2): after a copy-up has made the work directory,
    /// and with no guest lookalike, every guest path call that could name it
    /// answers `ENOENT`, through each ISA's production decode and venue:
    /// `openat` of it, of an entry in it, and via `..` from a child;
    /// `renameat2`, `linkat` and `symlinkat` into it. The listing of `/`
    /// omits it and nothing in it changes. The path codec answers first; the
    /// backend guard answers if a codec site is lost. (`mknodat` is not a
    /// venue call; its backend entry, `create_device`/`create_fifo`, is
    /// witnessed in `carrick-vfs`.)
    fn work_dir_unreachable_after_copy_up(x86: bool) {
        const SRC: &[u8] = b"/usr/lib/libc.so.6";
        let upper = tempfile::tempdir().unwrap();
        let fixture = attached_mutation_child(upper.path());
        let auth = authority_of(&fixture.dispatcher).in_cwd("/");
        // (aarch64 = canonical, x86_64 native) numbers.
        let call = |nrs: (u64, u64), args: [u64; 6], inputs: &[(usize, &[u8])]| {
            if x86 {
                fixture.child_call_x86(&auth, nrs.1, args, inputs)
            } else {
                fixture.child_call(&auth, nrs.0, args, inputs)
            }
        };
        let at = FDCWD as u64;
        let copied = call(
            (56, 257),
            [at, 0, carrick_abi::LINUX_O_RDWR, 0, 0, 0],
            &[(1, SRC)],
        );
        assert!(copied >= 0, "x86={x86}: copy-up: {copied}");
        let work = upper.path().join(COPY_UP_WORK_DIR);
        let snapshot = || {
            let mut seen = Vec::new();
            let mut dirs = vec![work.clone()];
            while let Some(dir) = dirs.pop() {
                for entry in std::fs::read_dir(&dir).unwrap() {
                    let path = entry.unwrap().path();
                    if path.is_dir() {
                        dirs.push(path.clone());
                    }
                    seen.push(path);
                }
            }
            seen.sort();
            seen
        };
        let before = snapshot();
        assert!(
            !before.is_empty(),
            "x86={x86}: the copy-up made its work directory"
        );

        let w = format!("/{COPY_UP_WORK_DIR}");
        let inside = |leaf: &str| format!("{w}/{leaf}");
        let dir_flags = carrick_abi::LINUX_O_RDONLY | carrick_abi::LINUX_O_DIRECTORY;
        let rd = carrick_abi::LINUX_O_RDONLY;
        for (path, flags) in [
            (w.clone(), dir_flags),
            (inside(".carrick.sweep.lock"), rd),
            (format!("/tmp/..{w}"), dir_flags),
            (format!("/tmp/..{w}/.carrick.sweep.lock"), rd),
        ] {
            let rc = call((56, 257), [at, 0, flags, 0, 0, 0], &[(1, path.as_bytes())]);
            assert_eq!(rc, -2, "x86={x86}: openat {path:?}");
        }
        let renamed = inside("renamed");
        let rc = call(
            (276, 316),
            [at, 0, at, 0, 0, 0],
            &[(1, SRC), (3, renamed.as_bytes())],
        );
        assert_eq!(rc, -2, "x86={x86}: renameat2 into it");
        let linked = inside("linked");
        let rc = call(
            (37, 265),
            [at, 0, at, 0, 0, 0],
            &[(1, SRC), (3, linked.as_bytes())],
        );
        assert_eq!(rc, -2, "x86={x86}: linkat into it");
        let symlinked = inside("symlinked");
        let rc = call(
            (36, 266),
            [0, at, 0, 0, 0, 0],
            &[(0, b"target"), (2, symlinked.as_bytes())],
        );
        assert_eq!(rc, -2, "x86={x86}: symlinkat into it");

        let listed: Vec<Vec<u8>> = fixture
            .venue_list(&auth, b"/")
            .into_iter()
            .filter(|name| name.windows(7).any(|w| w == b"carrick"))
            .collect();
        assert!(
            listed.is_empty(),
            "x86={x86}: getdents of / lists {listed:?}"
        );
        assert_eq!(
            snapshot(),
            before,
            "x86={x86}: nothing in the work directory"
        );
    }

    #[test]
    fn native_work_dir_unreachable_after_copy_up() {
        work_dir_unreachable_after_copy_up(false);
    }

    #[test]
    fn native_x86_work_dir_unreachable_after_copy_up() {
        work_dir_unreachable_after_copy_up(true);
    }

    #[test]
    fn native_unix_socket_path_stays_in_the_guest_namespace() {
        unix_socket_path_stays_in_the_guest_namespace(false);
    }

    #[test]
    fn native_x86_unix_socket_path_stays_in_the_guest_namespace() {
        unix_socket_path_stays_in_the_guest_namespace(true);
    }

    /// #3615 (round 2, P0-1): a mode without owner read-write is published
    /// through the guest-mode xattr. A failed `fsetxattr` of it (`ENOSPC`)
    /// publishes nothing and answers `ENOSPC`, for each trigger and ISA.
    #[test]
    fn native_copy_up_mode_xattr_failure_keeps_complete_lower() {
        use carrick_vfs::fs_backend::host::test_copy_up_fault::Step;
        for x86 in [false, true] {
            for trigger in [
                CopyUpTrigger::WritableOpen,
                CopyUpTrigger::HardLink,
                CopyUpTrigger::Rename,
            ] {
                copy_up_failure_keeps_complete_lower_with_mode(
                    trigger,
                    x86,
                    Step::ModeXattr,
                    libc::ENOSPC,
                    Some(0o444),
                );
            }
        }
    }

    /// [`copy_up_write_failure_keeps_complete_lower`]: WritableOpen from
    /// an aarch64 fork child (`openat` 56, `linkat` 37 or
    /// `renameat` 38).
    #[test]
    fn native_writable_open_copy_up_write_failure_keeps_complete_lower() {
        copy_up_write_failure_keeps_complete_lower(CopyUpTrigger::WritableOpen, false);
    }

    /// [`copy_up_write_failure_keeps_complete_lower`]: HardLink from
    /// an aarch64 fork child (`openat` 56, `linkat` 37 or
    /// `renameat` 38).
    #[test]
    fn native_hard_link_copy_up_write_failure_keeps_complete_lower() {
        copy_up_write_failure_keeps_complete_lower(CopyUpTrigger::HardLink, false);
    }

    /// [`copy_up_write_failure_keeps_complete_lower`]: Rename from
    /// an aarch64 fork child (`openat` 56, `linkat` 37 or
    /// `renameat` 38).
    #[test]
    fn native_rename_copy_up_write_failure_keeps_complete_lower() {
        copy_up_write_failure_keeps_complete_lower(CopyUpTrigger::Rename, false);
    }

    /// [`copy_up_write_failure_keeps_complete_lower`]: WritableOpen from
    /// an x86_64 fork child (`openat` 257, `link` 86 or
    /// `rename` 82, decoded by the production x86 entry decoder).
    #[test]
    fn native_x86_writable_open_copy_up_write_failure_keeps_complete_lower() {
        copy_up_write_failure_keeps_complete_lower(CopyUpTrigger::WritableOpen, true);
    }

    /// [`copy_up_write_failure_keeps_complete_lower`]: HardLink from
    /// an x86_64 fork child (`openat` 257, `link` 86 or
    /// `rename` 82, decoded by the production x86 entry decoder).
    #[test]
    fn native_x86_hard_link_copy_up_write_failure_keeps_complete_lower() {
        copy_up_write_failure_keeps_complete_lower(CopyUpTrigger::HardLink, true);
    }

    /// [`copy_up_write_failure_keeps_complete_lower`]: Rename from
    /// an x86_64 fork child (`openat` 257, `link` 86 or
    /// `rename` 82, decoded by the production x86 entry decoder).
    #[test]
    fn native_x86_rename_copy_up_write_failure_keeps_complete_lower() {
        copy_up_write_failure_keeps_complete_lower(CopyUpTrigger::Rename, true);
    }

    /// #3615: the staging file is flushed before it is published. A failed
    /// flush (`EIO`) on an aarch64 writable open publishes nothing.
    #[test]
    fn native_writable_open_copy_up_sync_failure_keeps_complete_lower() {
        use carrick_vfs::fs_backend::host::test_copy_up_fault::Step;
        copy_up_failure_keeps_complete_lower(
            CopyUpTrigger::WritableOpen,
            false,
            Step::Sync,
            libc::EIO,
        );
    }

    /// [`native_writable_open_copy_up_sync_failure_keeps_complete_lower`]
    /// from an x86_64 fork child.
    #[test]
    fn native_x86_writable_open_copy_up_sync_failure_keeps_complete_lower() {
        use carrick_vfs::fs_backend::host::test_copy_up_fault::Step;
        copy_up_failure_keeps_complete_lower(
            CopyUpTrigger::WritableOpen,
            true,
            Step::Sync,
            libc::EIO,
        );
    }

    /// #3615: the lower owner is applied to the staged copy before
    /// publication. A failed `chown` (`EIO`) publishes nothing, for each
    /// trigger from an aarch64 fork child.
    #[test]
    fn native_copy_up_owner_failure_keeps_complete_lower() {
        use carrick_vfs::fs_backend::host::test_copy_up_fault::Step;
        for trigger in [
            CopyUpTrigger::WritableOpen,
            CopyUpTrigger::HardLink,
            CopyUpTrigger::Rename,
        ] {
            copy_up_failure_keeps_complete_lower(trigger, false, Step::OwnerXattr, libc::EIO);
        }
    }

    /// [`native_copy_up_owner_failure_keeps_complete_lower`] from an x86_64
    /// fork child.
    #[test]
    fn native_x86_copy_up_owner_failure_keeps_complete_lower() {
        use carrick_vfs::fs_backend::host::test_copy_up_fault::Step;
        for trigger in [
            CopyUpTrigger::WritableOpen,
            CopyUpTrigger::HardLink,
            CopyUpTrigger::Rename,
        ] {
            copy_up_failure_keeps_complete_lower(trigger, true, Step::OwnerXattr, libc::EIO);
        }
    }

    /// #3615: the lower times are applied to the staged copy before
    /// publication. A failed `utimensat` (`EIO`) publishes nothing, for each
    /// trigger from an aarch64 fork child.
    #[test]
    fn native_copy_up_times_failure_keeps_complete_lower() {
        use carrick_vfs::fs_backend::host::test_copy_up_fault::Step;
        for trigger in [
            CopyUpTrigger::WritableOpen,
            CopyUpTrigger::HardLink,
            CopyUpTrigger::Rename,
        ] {
            copy_up_failure_keeps_complete_lower(trigger, false, Step::Times, libc::EIO);
        }
    }

    /// [`native_copy_up_times_failure_keeps_complete_lower`] from an x86_64
    /// fork child.
    #[test]
    fn native_x86_copy_up_times_failure_keeps_complete_lower() {
        use carrick_vfs::fs_backend::host::test_copy_up_fault::Step;
        for trigger in [
            CopyUpTrigger::WritableOpen,
            CopyUpTrigger::HardLink,
            CopyUpTrigger::Rename,
        ] {
            copy_up_failure_keeps_complete_lower(trigger, true, Step::Times, libc::EIO);
        }
    }

    /// #3590 (P0 1): an open file description for a copied-up lower file must
    /// keep its guest `st_ino` across both `unlink` and rename-over (via `fstat`
    /// on the held fd), while recreating the whited-out path after unlink still
    /// gets a fresh guest `st_ino` (`whiteout_recreate_new_ino`).
    #[test]
    fn native_open_fd_keeps_guest_inode_across_unlink_and_rename_over() {
        let fixture = mutation_child(Upper::Host);
        let authority = authority_of(&fixture.dispatcher).in_cwd("/");
        let stat_ino = |path: &[u8]| -> u64 {
            let (rc, bytes) = fixture.result(
                Some(&authority),
                record(
                    fixture.table,
                    HostFileOp::Newfstatat,
                    FDCWD,
                    [0; 4],
                    path,
                    carrick_personality_linux::native_host_file::LINUX_STAT_BYTES,
                ),
            );
            assert_eq!(rc, 0, "stat {}", String::from_utf8_lossy(path));
            <carrick_abi::LinuxStat as zerocopy::FromBytes>::read_from_bytes(&bytes)
                .unwrap()
                .st_ino
        };
        let fstat_ino = |fd: i64| -> u64 {
            let (rc, bytes) = fixture.result(
                Some(&authority),
                record(
                    fixture.table,
                    HostFileOp::Fstat,
                    fd as i32,
                    [0; 4],
                    b"",
                    carrick_personality_linux::native_host_file::LINUX_STAT_BYTES,
                ),
            );
            assert_eq!(rc, 0, "fstat fd {fd}");
            <carrick_abi::LinuxStat as zerocopy::FromBytes>::read_from_bytes(&bytes)
                .unwrap()
                .st_ino
        };
        let rename = |old: &[u8], new: &[u8]| {
            fixture.child_call(
                &authority,
                276,
                [FDCWD as u64, 0, FDCWD as u64, 0, 0, 0],
                &[(1, old), (3, new)],
            )
        };
        let unlink = |path: &[u8]| {
            fixture.child_call(
                &authority,
                35, // aarch64 unlinkat
                [FDCWD as u64, 0, 0, 0, 0, 0],
                &[(1, path)],
            )
        };

        // 1. Held fd across unlink of a copied-up lower file, then whiteout recreate.
        let ino_unlink = stat_ino(b"/etc/ld.so.cache");
        assert_eq!(rename(b"/etc/ld.so.cache", b"/etc/ld.so.cache.moved"), 0);
        let fd_unlink = fixture.venue_open(&authority, b"/etc/ld.so.cache.moved", 0, 0);
        assert!(fd_unlink >= 0, "open moved file failed: {fd_unlink}");
        assert_eq!(
            fstat_ino(fd_unlink),
            ino_unlink,
            "fstat before unlink must report lower guest st_ino"
        );
        assert_eq!(unlink(b"/etc/ld.so.cache.moved"), 0);
        assert_eq!(
            fstat_ino(fd_unlink),
            ino_unlink,
            "fstat on held fd after unlink must keep lower guest st_ino"
        );
        // Recreate the whited-out lower path: must get a fresh guest st_ino.
        let fd_recreated = fixture.venue_open(&authority, b"/etc/ld.so.cache", CREATE, 0o644);
        assert!(fd_recreated >= 0, "recreate failed: {fd_recreated}");
        let ino_recreated_path = stat_ino(b"/etc/ld.so.cache");
        let ino_recreated_fd = fstat_ino(fd_recreated);
        assert_eq!(ino_recreated_path, ino_recreated_fd);
        assert_ne!(
            ino_recreated_path, ino_unlink,
            "recreated file over whiteout must not inherit deleted lower st_ino"
        );

        // 2. Held fd across rename-over of a copied-up lower file.
        let ino_victim = stat_ino(b"/usr/lib/libc.so.6");
        assert_eq!(rename(b"/usr/lib/libc.so.6", b"/tmp/libc.so.6"), 0);
        let fd_victim = fixture.venue_open(&authority, b"/tmp/libc.so.6", 0, 0);
        assert!(fd_victim >= 0, "open victim failed: {fd_victim}");
        assert_eq!(
            fstat_ino(fd_victim),
            ino_victim,
            "fstat before rename-over must report lower guest st_ino"
        );
        let fd_winner = fixture.venue_open(&authority, b"/tmp/winner", CREATE, 0o644);
        assert!(fd_winner >= 0, "create winner failed: {fd_winner}");
        let ino_winner = stat_ino(b"/tmp/winner");
        assert_ne!(ino_winner, ino_victim);
        assert_eq!(rename(b"/tmp/winner", b"/tmp/libc.so.6"), 0);
        assert_eq!(
            fstat_ino(fd_victim),
            ino_victim,
            "fstat on held fd after rename-over must keep lower guest st_ino"
        );
        assert_eq!(
            stat_ino(b"/tmp/libc.so.6"),
            ino_winner,
            "renamed-over path must now report winner st_ino"
        );
    }

    #[test]
    fn native_child_utimens_dispatch_preserves_times_null_and_errno_matrix() {
        use carrick_abi::{LINUX_AT_SYMLINK_NOFOLLOW, LINUX_UTIME_NOW, LINUX_UTIME_OMIT};
        let fixture = mutation_child(Upper::Host);
        let authority = authority_of(&fixture.dispatcher).in_cwd("/tmp");
        let file = fixture.venue_open(&authority, b"time", CREATE, 0o644);
        let time_bytes = |atime: (i64, i64), mtime: (i64, i64)| {
            [atime.0, atime.1, mtime.0, mtime.1]
                .into_iter()
                .flat_map(i64::to_ne_bytes)
                .collect::<Vec<_>>()
        };
        let times = time_bytes((100, 123), (200, 456));
        let set = |path: &[u8], times: &[u8], flags| {
            fixture.child_call(
                &authority,
                88,
                [FDCWD as u64, 0, 0, flags, 0, 0],
                &[(1, path), (2, times)],
            )
        };
        assert_eq!(set(b"time", &times, 0), 0);
        let stat = fixture
            .dispatcher
            .fs
            .rootfs_vfs
            .overlay
            .real_stat("/tmp/time", false)
            .unwrap();
        assert_eq!(stat.atime, (100, 123));
        assert_eq!(stat.mtime, (200, 456));
        let omit = time_bytes((0, LINUX_UTIME_OMIT), (0, LINUX_UTIME_OMIT));
        assert_eq!(set(b"time", &omit, 0), 0);
        assert_eq!(set(b"missing", &omit, 0), -2);
        assert_eq!(
            fixture.child_call(&authority, 88, [file as u64, 0, 0, 0, 0, 0], &[(2, &times)]),
            0
        );
        assert_eq!(
            fixture.child_call(&authority, 88, [999, 0, 0, 0, 0, 0], &[(2, &omit)]),
            -9
        );
        assert_eq!(
            fixture.child_call(&authority, 88, [FDCWD as u64, 0, 0, 0, 0, 0], &[]),
            -14
        );
        assert_eq!(set(b"time", &time_bytes((0, -1), (0, 0)), 0), -22);
        assert_eq!(
            set(b"time", &time_bytes((0, 0), (0, 1_000_000_000)), 0),
            -22
        );
        assert_eq!(set(b"time", &times, 0x1000), -22);
        assert_eq!(set(b"", &times, 0), -2);
        assert_eq!(set(b"/etc/ld.so.cache/x", &times, 0), -20);
        assert_eq!(set(&[b'x'; 256], &times, 0), -36);
        assert_eq!(
            fixture.child_call(
                &authority,
                36,
                [0, FDCWD as u64, 0, 0, 0, 0],
                &[(0, b"time"), (2, b"time-link")],
            ),
            0
        );
        assert_eq!(set(b"time-link", &times, LINUX_AT_SYMLINK_NOFOLLOW), 0);
        let link = fixture
            .dispatcher
            .fs
            .rootfs_vfs
            .overlay
            .real_stat("/tmp/time-link", true)
            .unwrap();
        assert_eq!(link.mtime, (200, 456));
        assert_eq!(
            set(
                b"time-link",
                &time_bytes((0, LINUX_UTIME_OMIT), (0, LINUX_UTIME_NOW)),
                0
            ),
            0
        );
        let target = fixture
            .dispatcher
            .fs
            .rootfs_vfs
            .overlay
            .real_stat("/tmp/time", false)
            .unwrap();
        assert_eq!(target.atime, (100, 123));
        assert!(target.mtime.0 > 200);
        assert_eq!(
            fixture.child_call(
                &authority,
                88,
                [FDCWD as u64, 0, 0, 0, 0, 0],
                &[(1, b"time")]
            ),
            0
        );
        let target = fixture
            .dispatcher
            .fs
            .rootfs_vfs
            .overlay
            .real_stat("/tmp/time", false)
            .unwrap();
        assert_eq!(target.atime, target.mtime);
    }

    #[test]
    fn native_child_truncate_dispatch_preserves_resize_access_and_errno_matrix() {
        for upper in [Upper::Memory, Upper::Host] {
            let fixture = mutation_child(upper);
            let authority = authority_of(&fixture.dispatcher).in_cwd("/tmp");
            let file = fixture.venue_open(&authority, b"size", CREATE, 0o644);
            assert_eq!(fixture.venue_write(file, b"abcdef"), 6);
            let resize = |fd: i64, length| {
                fixture.child_call(&authority, 46, [fd as u64, length, 0, 0, 0, 0], &[])
            };
            assert_eq!(resize(file, 3), 0, "{upper:?}");
            assert_eq!(fixture.venue_contents(&authority, b"size"), b"abc");
            assert_eq!(resize(file, 8), 0);
            assert_eq!(
                fixture.venue_contents(&authority, b"size"),
                b"abc\0\0\0\0\0"
            );
            assert_eq!(resize(999, u64::MAX), -22);
            assert_eq!(resize(999, 1), -9);
            let readonly = fixture.venue_open(&authority, b"size", carrick_abi::LINUX_O_RDONLY, 0);
            assert_eq!(resize(readonly, 1), -22);
            let directory = fixture.venue_open(&authority, b"/tmp", carrick_abi::LINUX_O_RDONLY, 0);
            assert_eq!(resize(directory, 1), -21);
            let path_resize = |path: &[u8], length| {
                fixture.child_call(&authority, 45, [0, length, 0, 0, 0, 0], &[(0, path)])
            };
            assert_eq!(
                path_resize(b"size", 2),
                if matches!(upper, Upper::Host) { 0 } else { -30 }
            );
            assert_eq!(path_resize(b"missing", 1), -2);
            assert_eq!(path_resize(b"", 1), -2);
            assert_eq!(path_resize(b"/tmp", 1), -21);
            assert_eq!(path_resize(b"/etc/ld.so.cache/x", 1), -20);
            assert_eq!(path_resize(&[b'x'; 256], 1), -36);
            assert_eq!(path_resize(b"missing", u64::MAX), -22);
            let region = fixture.owner.region();
            let ring = region.fd(crate::el1_zone::HostLockWait);
            if let Some(released) = ring.close(fixture.ring_fd(), fd::Fd(file as i32)).unwrap() {
                fixture.owner.release(released.backing).unwrap();
            }
            assert_eq!(resize(file, 1), -9);
        }
    }

    /// #231 (apt's `chown`/`chmod` warnings): a ring child's `fchmod`,
    /// `fchown`, `fchmodat` and `fchownat` are the host task's cores under
    /// the child's own credentials, carried in its access context: root may
    /// give a file away, an unprivileged caller may not (EPERM), its owner
    /// may keep its own uid and set its own group, and -1 is always allowed. A closed descriptor is EBADF, a missing path ENOENT,
    /// a contended or in-zone resource never guessed.
    #[test]
    fn native_child_chmod_chown_dispatch_with_the_callers_credentials() {
        let unchanged = u64::from(u32::MAX);
        for upper in [Upper::Memory, Upper::Host] {
            let fixture = mutation_child(upper);
            let root = authority_of(&fixture.dispatcher).in_cwd("/tmp");
            let other = root.as_user(&fixture.dispatcher, 65534);
            let file = fixture.venue_open(&root, b"attr", CREATE, 0o644);
            assert!(file >= 0, "{upper:?}: create: {file}");
            let fchmod = |caller: &CallerAccess, fd: i64, mode| {
                fixture.child_call(caller, 52, [fd as u64, mode, 0, 0, 0, 0], &[])
            };
            let fchown = |caller: &CallerAccess, fd: i64, uid, gid| {
                fixture.child_call(caller, 55, [fd as u64, uid, gid, 0, 0, 0], &[])
            };
            let chmodat = |caller: &CallerAccess, path: &[u8], mode| {
                fixture.child_call(caller, 53, [FDCWD as u64, 0, mode, 0, 0, 0], &[(1, path)])
            };
            let chownat = |caller: &CallerAccess, path: &[u8], uid, gid, flags| {
                fixture.child_call(
                    caller,
                    54,
                    [FDCWD as u64, 0, uid, gid, flags, 0],
                    &[(1, path)],
                )
            };
            assert_eq!(fchmod(&root, file, 0o640), 0, "{upper:?}");
            assert_eq!(chmodat(&root, b"attr", 0o600), 0, "{upper:?}");
            assert_eq!(fchown(&root, file, 4321, 4321), 0, "{upper:?}");
            assert_eq!(
                chownat(
                    &root,
                    b"attr",
                    0,
                    unchanged,
                    carrick_abi::LINUX_AT_SYMLINK_NOFOLLOW
                ),
                0,
                "{upper:?}"
            );
            let eperm = carrick_abi::LINUX_EPERM.guest_retval();
            assert_eq!(fchown(&other, file, 0, unchanged), eperm, "{upper:?}");
            assert_eq!(
                chownat(&other, b"attr", 0, unchanged, 0),
                eperm,
                "{upper:?}"
            );
            assert_eq!(
                chownat(&other, b"attr", unchanged, 0, 0),
                eperm,
                "{upper:?}"
            );
            assert_eq!(fchown(&other, file, unchanged, unchanged), 0, "{upper:?}");
            // chown(2): once the file is its own, the unprivileged caller may
            // "change" the uid to its own and the group to one it is in,
            // and still may not give the file away or pick a foreign group.
            assert_eq!(fchown(&root, file, 65534, 65534), 0, "{upper:?}");
            assert_eq!(fchown(&other, file, 65534, unchanged), 0, "{upper:?}");
            assert_eq!(
                chownat(&other, b"attr", 65534, unchanged, 0),
                0,
                "{upper:?}"
            );
            assert_eq!(
                chownat(
                    &other,
                    b"attr",
                    unchanged,
                    65534,
                    carrick_abi::LINUX_AT_SYMLINK_NOFOLLOW
                ),
                0,
                "{upper:?}"
            );
            assert_eq!(fchown(&other, file, 65534, 0), eperm, "{upper:?}");
            assert_eq!(chownat(&other, b"attr", 4321, 65534, 0), eperm, "{upper:?}");
            assert_eq!(fchmod(&root, 999, 0o600), -9);
            assert_eq!(fchown(&root, 999, unchanged, unchanged), -9);
            assert_eq!(chmodat(&root, b"missing", 0o600), -2);
            assert_eq!(chownat(&root, b"missing", unchanged, unchanged, 0), -2);
            assert_eq!(chownat(&root, b"attr", 0, 0, 0x200), -22);
        }
    }

    #[test]
    fn native_child_ftruncate_retains_the_inherited_physical_file_after_host_close() {
        for upper in [Upper::Memory, Upper::Host] {
            let mut fixture = writable_fixture(upper);
            fixture
                .dispatcher
                .kernel_binding
                .read()
                .kernel()
                .install_ipc_for_test(Arc::clone(&fixture.owner));
            let opened = root_openat(&mut fixture.dispatcher, b"/tmp/inherited-size\0", CREATE);
            assert!(opened >= 0);
            let context = fixture.dispatcher.capture_one_task_context().unwrap();
            let original = Arc::downgrade(
                &context
                    .resources()
                    .files()
                    .slot(FileSlotNumber::for_open_fd(opened as i32).unwrap())
                    .unwrap()
                    .description(),
            );
            let region = fixture.owner.region();
            let ring = region.fd(crate::el1_zone::HostLockWait);
            let mut storage = region
                .provision_descriptors(64, &crate::el1_zone::HostLockWait)
                .unwrap();
            let child = ring.fork(fixture.ring_fd(), &mut storage).unwrap().to_raw();
            fixture.table = [child.authority, child.index, child.generation];
            let mut memory = super::super::outcome::LinearMemory::new(0x4000, vec![0; 4096]);
            let closed = fixture
                .dispatcher
                .dispatch(
                    &context,
                    super::super::SyscallRequest::new(
                        57,
                        crate::compat::SyscallArgs::from([opened as u64, 0, 0, 0, 0, 0]),
                    ),
                    &mut memory,
                    &crate::compat::CompatReporter::default(),
                )
                .unwrap();
            assert!(matches!(closed, DispatchOutcome::Returned { value: 0 }));
            assert!(original.upgrade().is_none(), "no publication-owner cycle");
            let authority = authority_of(&fixture.dispatcher);
            assert_eq!(
                fixture.child_call(&authority, 46, [opened as u64, 5, 0, 0, 0, 0], &[],),
                0,
                "{upper:?}"
            );
            assert_eq!(
                fixture.venue_contents(&authority, b"/tmp/inherited-size"),
                [0; 5]
            );
            assert_eq!(
                fixture.child_call(&authority, 88, [opened as u64, 0, 0, 0, 0, 0], &[],),
                0,
                "{upper:?}: inherited futimens"
            );
            if let Some(released) = ring
                .close(fixture.ring_fd(), fd::Fd(opened as i32))
                .unwrap()
            {
                fixture.owner.release(released.backing).unwrap();
            }
            assert_eq!(
                fixture.child_call(&authority, 46, [opened as u64, 5, 0, 0, 0, 0], &[],),
                -9
            );
        }
    }

    /// #2867 (and #2414 review P0-2): a socket the run root's host table
    /// created and a native member's ring namespace names (a child that
    /// inherited it across fork, or the root itself once its table is the
    /// ring's) is a physical hold of the root's own description, not a
    /// native network socket. The member's `fstat` answers S_IFSOCK, and its
    /// socket calls are the host socket's own: `getsockname` names the
    /// bound address, and `accept4` takes the connection the root queued.
    /// An inherited regular file is still a proven non-socket (ENOTSOCK).
    /// Red before the fix: each call on the held socket was refused (the
    /// ring's counted ENOSYS), so an x86 root that forked could never
    /// accept on its listener.
    #[test]
    fn an_inherited_root_socket_is_served_in_a_native_child() {
        let mut fixture = writable_fixture(Upper::Memory);
        let file = root_openat(&mut fixture.dispatcher, b"/tmp/not-a-socket\0", CREATE);
        assert!(file >= 0, "a regular file: {file}");
        // `u64::MAX` names a `sockaddr_in` of 127.0.0.1 and `port`.
        let root_call =
            |dispatcher: &mut SyscallDispatcher, nr: u64, args: [u64; 6], port: [u8; 2]| {
                const BASE: u64 = 0x4_0000;
                let mut memory = super::super::outcome::LinearMemory::new(BASE, vec![0u8; 0x1000]);
                memory.bytes[..2].copy_from_slice(&2u16.to_le_bytes());
                memory.bytes[2..4].copy_from_slice(&port);
                memory.bytes[4..8].copy_from_slice(&[127, 0, 0, 1]);
                let context = dispatcher.capture_one_task_context().unwrap();
                let args = args.map(|arg| if arg == u64::MAX { BASE } else { arg });
                match dispatcher
                    .dispatch(
                        &context,
                        super::super::SyscallRequest::new(nr, crate::compat::SyscallArgs(args)),
                        &mut memory,
                        &crate::compat::CompatReporter::default(),
                    )
                    .unwrap()
                {
                    DispatchOutcome::Returned { value } => value,
                    DispatchOutcome::Errno { errno } => errno.guest_retval(),
                    other => panic!("unexpected outcome {other:?}"),
                }
            };
        let socket = carrick_abi::syscall::nr::SOCKET.raw() as u64;
        let bind = carrick_abi::syscall::nr::BIND.raw() as u64;
        let listen = carrick_abi::syscall::nr::LISTEN.raw() as u64;
        let fd = root_call(&mut fixture.dispatcher, socket, [2, 1, 0, 0, 0, 0], [0; 2]);
        assert!(fd >= 0, "the root's AF_INET stream socket: {fd}");
        let bound = root_call(
            &mut fixture.dispatcher,
            bind,
            [fd as u64, u64::MAX, 16, 0, 0, 0],
            [0; 2],
        );
        assert_eq!(bound, 0, "bind 127.0.0.1:0");
        assert_eq!(
            root_call(
                &mut fixture.dispatcher,
                listen,
                [fd as u64, 4, 0, 0, 0, 0],
                [0; 2]
            ),
            0
        );
        let region = fixture.owner.region();
        let ring = region.fd(crate::el1_zone::HostLockWait);
        let mut storage = region
            .provision_descriptors(64, &crate::el1_zone::HostLockWait)
            .unwrap();
        let child = ring.fork(fixture.ring_fd(), &mut storage).unwrap().to_raw();
        fixture.table = [child.authority, child.index, child.generation];

        let fstat = record(
            fixture.table,
            HostFileOp::Fstat,
            fd as i32,
            [0; 4],
            &[],
            carrick_personality_linux::native_host_file::LINUX_STAT_BYTES,
        );
        let (result, stat) = fixture.result(None, fstat);
        assert_eq!(result, 0);
        let mode = u32::from_le_bytes(stat[16..20].try_into().unwrap());
        assert_eq!(
            mode & carrick_abi::LINUX_S_IFMT,
            carrick_abi::LINUX_S_IFSOCK,
            "the child's fstat sees a socket"
        );

        let root = fixture.dispatcher.capture_one_task_context().unwrap();
        let stamped = |fd: i32, call: Vec<u8>| {
            let mut input = host_file::NetCaller {
                task: root.task().key(),
                ns_pid: std::num::NonZeroU32::new(7).unwrap(),
                ids: host_file::AccessIds {
                    ruid: 0,
                    euid: 0,
                    suid: 0,
                    fsuid: 0,
                    rgid: 0,
                    egid: 0,
                    sgid: 0,
                    fsgid: 0,
                },
                cap_effective: 0,
            }
            .encode()
            .to_vec();
            input.extend_from_slice(&call);
            let segments = host_file::NetCall::decode(&call).unwrap();
            let output = host_file::NetCall::output_capacity(segments.segments());
            record(
                fixture.table,
                HostFileOp::NetSyscall,
                fd,
                [0; 4],
                &input,
                output,
            )
        };
        let getsockname = |fd: i32| {
            stamped(
                fd,
                host_file::NetCall::encode(
                    carrick_abi::syscall::nr::GETSOCKNAME.raw(),
                    [fd as u64, 0x20_0000, 0x30_0000, 0, 0, 0],
                    &[
                        host_file::NetSegment {
                            address: 0x20_0000,
                            len: 16,
                            input: false,
                            output: true,
                        },
                        host_file::NetSegment {
                            address: 0x30_0000,
                            len: 4,
                            input: true,
                            output: true,
                        },
                    ],
                    &[&16u32.to_le_bytes()],
                )
                .unwrap(),
            )
        };
        let accept = stamped(
            fd as i32,
            host_file::NetCall::encode(
                carrick_abi::syscall::nr::ACCEPT4.raw(),
                [fd as u64, 0, 0, 0, 0, 0],
                &[],
                &[],
            )
            .unwrap(),
        );
        let named = getsockname(fd as i32);
        let segments: Vec<_> = host_file::NetCall::decode(
            host_file::NetCaller::split(host_file::request_parts(&named).unwrap().1)
                .unwrap()
                .1,
        )
        .unwrap()
        .segments()
        .to_vec();
        let (result, output) = fixture.result(None, named);
        assert_eq!(result, 0, "getsockname of the held listener");
        let (_, written) = host_file::NetCall::decode_written(&segments, &output).unwrap();
        let address = written
            .iter()
            .find(|(address, _)| *address == 0x20_0000)
            .map(|(_, bytes)| bytes.to_vec())
            .unwrap();
        assert_eq!(&address[4..8], &[127, 0, 0, 1], "the bound address");
        let port = [address[2], address[3]];
        assert_ne!(port, [0, 0], "a bound port");
        // The root queues a connection on its listener; the child takes it.
        let peer = root_call(&mut fixture.dispatcher, socket, [2, 1, 0, 0, 0, 0], [0; 2]);
        assert!(peer >= 0, "the root's connecting socket: {peer}");
        let connect = carrick_abi::syscall::nr::CONNECT.raw() as u64;
        assert_eq!(
            root_call(
                &mut fixture.dispatcher,
                connect,
                [peer as u64, u64::MAX, 16, 0, 0, 0],
                port,
            ),
            0,
            "the root connects to its listener"
        );
        let (accepted, _) = fixture.result(None, accept);
        assert!(
            accepted >= 0 && accepted != fd,
            "accept4 on the held listener takes the queued connection: {accepted}"
        );
        assert_eq!(
            fixture.result(None, getsockname(file as i32)).0,
            carrick_abi::LINUX_ENOTSOCK.guest_retval(),
            "an inherited regular file is not a socket"
        );
    }

    #[test]
    fn native_child_write_serves_parent_redirected_stdout_after_host_close() {
        for upper in [Upper::Memory, Upper::Host] {
            let mut fixture = writable_fixture(upper);
            let opened = root_openat(&mut fixture.dispatcher, b"/tmp/redirected\0", CREATE);
            assert!(opened >= 0, "{upper:?}: host open returned {opened}");
            let context = fixture.dispatcher.capture_one_task_context().unwrap();
            let original = Arc::downgrade(
                &context
                    .resources()
                    .files()
                    .slot(FileSlotNumber::for_open_fd(opened as i32).unwrap())
                    .unwrap()
                    .description(),
            );
            let region = fixture.owner.region();
            let ring = region.fd(crate::el1_zone::HostLockWait);
            ring.dup2(fixture.ring_fd(), fd::Fd(opened as i32), fd::Fd(1))
                .unwrap();
            let mut storage = region
                .provision_descriptors(64, &crate::el1_zone::HostLockWait)
                .unwrap();
            let child = ring.fork(fixture.ring_fd(), &mut storage).unwrap();
            let raw = child.to_raw();
            let child_table = [raw.authority, raw.index, raw.generation];
            let mut memory = super::super::outcome::LinearMemory::new(0x4000, vec![0; 4096]);
            let closed = fixture
                .dispatcher
                .dispatch(
                    &context,
                    super::super::SyscallRequest::new(
                        57,
                        crate::compat::SyscallArgs::from([opened as u64, 0, 0, 0, 0, 0]),
                    ),
                    &mut memory,
                    &crate::compat::CompatReporter::default(),
                )
                .unwrap();
            assert!(matches!(closed, DispatchOutcome::Returned { value: 0 }));
            assert!(original.upgrade().is_none(), "no publication-owner cycle");
            let mut bytes = record(
                child_table,
                HostFileOp::Write,
                1,
                [UNLIMITED, 0, 0, 0],
                b"child\n",
                0,
            );
            let result =
                match fixture
                    .dispatcher
                    .serve_native_host_file_in(&fixture.owner, &mut bytes, None)
                {
                    Ok(_) => host_file::reply(&bytes).unwrap().result,
                    Err(NativeHostFileRefusal) => -38,
                };
            assert_eq!(
                result, 6,
                "{upper:?}: native redirected write returned {result}"
            );
            assert_eq!(
                fixture.venue_contents(&authority_of(&fixture.dispatcher), b"/tmp/redirected"),
                b"child\n",
            );
            assert!(fixture.dispatcher.stdout().is_empty());
            let next = record(
                child_table,
                HostFileOp::Write,
                1,
                [UNLIMITED, 0, 0, 0],
                b"next\n",
                0,
            );
            assert_eq!(fixture.result(None, next).0, 5);
            assert_eq!(
                fixture.venue_contents(&authority_of(&fixture.dispatcher), b"/tmp/redirected"),
                b"child\nnext\n",
                "the inherited description retains its cursor",
            );
            if let Some(released) = ring.close(child, fd::Fd(1)).unwrap() {
                fixture.owner.release(released.backing).unwrap();
            }
            let closed = record(
                child_table,
                HostFileOp::Write,
                1,
                [UNLIMITED, 0, 0, 0],
                b"must not land",
                0,
            );
            assert_eq!(fixture.result(None, closed).0, -9);
            ring.retire_table(child, |_| false, |_| unreachable!())
                .unwrap();
            fixture.owner.drain_retired_tables().unwrap();
        }
    }

    #[test]
    fn native_stdio_fstat_is_the_dispatchers_implicit_stdio_record() {
        let fixture = fixture();
        let bytes = record(
            fixture.table,
            HostFileOp::Fstat,
            2,
            [0; 4],
            &[],
            carrick_personality_linux::native_host_file::LINUX_STAT_BYTES,
        );
        let (result, output) = fixture.result(None, bytes);
        assert_eq!(result, 0);
        let expected = super::super::format_stat::linux_stat(
            &super::super::fs::implicit_stdio_stat_record(&fixture.dispatcher.fs.pty_table, 2),
        );
        assert_eq!(output, expected.as_bytes());
    }

    #[test]
    fn closed_descriptor_replies_ebadf_and_unserved_resources_refuse() {
        let fixture = fixture();
        let closed = record(fixture.table, HostFileOp::Write, 9, [0; 4], b"x", 0);
        assert_eq!(
            fixture.result(None, closed).0,
            carrick_abi::LINUX_EBADF.guest_retval()
        );
        // An inherited explicit host description is a later slice.
        let mut regular = record(fixture.table, HostFileOp::Write, 3, [0; 4], b"x", 0);
        assert_eq!(
            fixture.serve(None, &mut regular),
            Err(NativeHostFileRefusal)
        );
        assert_eq!(host_file::reply(&regular), None);
        // The run's stdin stream is not written through this venue yet.
        let mut stdin = record(fixture.table, HostFileOp::Write, 0, [0; 4], b"x", 0);
        assert_eq!(fixture.serve(None, &mut stdin), Err(NativeHostFileRefusal));
        assert!(fixture.dispatcher.stdout().is_empty());
    }

    fn pollfds(entries: &[(i32, i16, i16)]) -> Vec<u8> {
        entries
            .iter()
            .flat_map(|&(fd, events, revents)| {
                let mut entry = [0u8; host_file::POLLFD_BYTES];
                entry[..4].copy_from_slice(&fd.to_le_bytes());
                entry[4..6].copy_from_slice(&events.to_le_bytes());
                entry[6..].copy_from_slice(&revents.to_le_bytes());
                entry
            })
            .collect()
    }

    fn poll_record(table: [u64; 3], wait: u64, entries: &[(i32, i16, i16)]) -> Vec<u8> {
        let input = pollfds(entries);
        record(
            table,
            HostFileOp::Poll,
            -1,
            [wait, 0, 0, 0],
            &input,
            input.len(),
        )
    }

    #[test]
    fn native_stdio_poll_snapshot_reports_the_dispatchers_stdio_readiness() {
        use carrick_abi::{LINUX_POLLIN, LINUX_POLLNVAL, LINUX_POLLOUT};
        let fixture = fixture();
        // Rust std's startup check (no events, zero timeout) over stdout and
        // stderr: nothing is ready and nothing is invalid. The stale revents
        // the guest left are overwritten.
        let (result, output) = fixture.result(
            None,
            poll_record(
                fixture.table,
                host_file::PollWait::Snapshot.raw(),
                &[(1, 0, 0x7fff), (-1, LINUX_POLLIN, 0x7fff), (2, 0, 0x7fff)],
            ),
        );
        assert_eq!(result, 0);
        assert_eq!(
            output,
            pollfds(&[(1, 0, 0), (-1, LINUX_POLLIN, 0), (2, 0, 0)])
        );
        // The captured stdout route is always writable, never readable; an
        // absent descriptor is POLLNVAL and counts as ready.
        let (result, output) = fixture.result(
            None,
            poll_record(
                fixture.table,
                host_file::PollWait::Snapshot.raw(),
                &[(1, LINUX_POLLIN | LINUX_POLLOUT, 0), (9, LINUX_POLLIN, 0)],
            ),
        );
        assert_eq!(result, 2);
        assert_eq!(
            output,
            pollfds(&[
                (1, LINUX_POLLIN | LINUX_POLLOUT, LINUX_POLLOUT),
                (9, LINUX_POLLIN, LINUX_POLLNVAL),
            ])
        );
        // A caller that would wait gets its ready snapshot.
        let (result, _) = fixture.result(
            None,
            poll_record(
                fixture.table,
                host_file::PollWait::MayWait.raw(),
                &[(2, LINUX_POLLOUT, 0)],
            ),
        );
        assert_eq!(result, 1);
    }

    #[test]
    fn native_poll_never_waits_or_answers_part_of_a_set() {
        use carrick_abi::{LINUX_POLLIN, LINUX_POLLOUT};
        let fixture = fixture();
        // An empty snapshot for a caller that would wait is refused, not a
        // fake timeout: no reply is written.
        let mut empty = poll_record(
            fixture.table,
            host_file::PollWait::MayWait.raw(),
            &[(1, LINUX_POLLIN, 0)],
        );
        assert_eq!(fixture.serve(None, &mut empty), Err(NativeHostFileRefusal));
        assert_eq!(host_file::reply(&empty), None);
        // A resource this venue does not observe refuses the whole set.
        let mut unobserved = poll_record(
            fixture.table,
            host_file::PollWait::Snapshot.raw(),
            &[(1, LINUX_POLLOUT, 0), (3, LINUX_POLLIN, 0)],
        );
        assert_eq!(
            fixture.serve(None, &mut unobserved),
            Err(NativeHostFileRefusal)
        );
        assert_eq!(host_file::reply(&unobserved), None);
        // Unknown wait words and torn arrays are not guessed at.
        let mut unknown = poll_record(fixture.table, 7, &[(1, LINUX_POLLOUT, 0)]);
        assert_eq!(
            fixture.serve(None, &mut unknown),
            Err(NativeHostFileRefusal)
        );
        let mut torn = record(
            fixture.table,
            HostFileOp::Poll,
            -1,
            [host_file::PollWait::Snapshot.raw(), 0, 0, 0],
            &[1, 0, 0],
            3,
        );
        assert_eq!(fixture.serve(None, &mut torn), Err(NativeHostFileRefusal));
    }

    /// A description the venue opened is polled through its own
    /// description readiness: the same answer the dispatcher gives a host
    /// task's descriptor for that description.
    #[test]
    fn native_poll_reports_a_venue_opened_descriptions_readiness() {
        use carrick_abi::{LINUX_POLLIN, LINUX_POLLOUT};
        let fixture = rootfs_fixture();
        let authority = authority_of(&fixture.dispatcher);
        let (fd, _) = fixture.result(
            Some(&authority),
            record(
                fixture.table,
                HostFileOp::Openat,
                FDCWD,
                [carrick_abi::LINUX_O_RDONLY, 0, 0, 0],
                b"/lib/libc.so.6",
                0,
            ),
        );
        assert_eq!(fd, 4, "lowest free descriptor after stdio and fd 3");
        let (result, output) = fixture.result(
            None,
            poll_record(
                fixture.table,
                host_file::PollWait::MayWait.raw(),
                &[(fd as i32, LINUX_POLLIN | LINUX_POLLOUT, 0)],
            ),
        );
        // A regular file is always readable and writable for poll.
        assert_eq!(result, 1);
        assert_eq!(
            output,
            pollfds(&[(
                fd as i32,
                LINUX_POLLIN | LINUX_POLLOUT,
                LINUX_POLLIN | LINUX_POLLOUT
            )])
        );
    }

    /// The ring staged the set while every member was host-backed, but a
    /// member was replaced by an in-zone object before the carrier served
    /// it (another thread's dup2). The carrier cannot observe that object,
    /// and calling it absent (POLLNVAL) would be wrong: the whole set is
    /// refused and no reply is written.
    #[test]
    fn native_poll_refuses_a_member_replaced_by_an_in_zone_object() {
        use carrick_abi::{LINUX_POLLIN, LINUX_POLLOUT};
        use carrick_el1_abi::ipc::pipe::End;
        let fixture = fixture();
        let table = fd::TableId::from_raw(fd::RawTableId {
            authority: fixture.table[0],
            index: fixture.table[1],
            generation: fixture.table[2],
        });
        let pipe = super::super::fs::pipe::PipeInner::create(
            Arc::clone(&fixture.owner),
            1,
            super::super::fs::pipe::PIPE_BUF,
        )
        .unwrap();
        // Replace fd 3 (a host description) with the pipe's read end, as a
        // dup2 from another thread would after the ring staged the set.
        let region = fixture.owner.region();
        if let Some(closed) = region
            .fd(crate::el1_zone::HostLockWait)
            .close(table, fd::Fd(3))
            .unwrap()
        {
            fixture.owner.release(closed.backing).unwrap();
        }
        pipe.retain_endpoint(End::Reader);
        pipe.install_endpoint_for_test(End::Reader, table, fd::Fd(3))
            .unwrap();
        let mut replaced = poll_record(
            fixture.table,
            host_file::PollWait::Snapshot.raw(),
            &[(1, LINUX_POLLOUT, 0), (3, LINUX_POLLIN, 0)],
        );
        assert_eq!(
            fixture.serve(None, &mut replaced),
            Err(NativeHostFileRefusal)
        );
        assert_eq!(host_file::reply(&replaced), None);
    }

    #[test]
    fn path_calls_without_the_callers_authority_are_refused() {
        let fixture = rootfs_fixture();
        let mut open = record(
            fixture.table,
            HostFileOp::Openat,
            FDCWD,
            [0; 4],
            b"/etc/ld.so.cache",
            0,
        );
        assert_eq!(fixture.serve(None, &mut open), Err(NativeHostFileRefusal));
        assert_eq!(host_file::reply(&open), None);
    }

    /// The carrier's descriptor-ceiling word, as the EL1 vector reads it.
    #[derive(Debug, Default)]
    struct CeilingWord(std::sync::atomic::AtomicU32);
    impl carrick_hal::FdCeilingPublisher for CeilingWord {
        fn raise(&self, maximum: u32) {
            self.0
                .fetch_max(maximum, std::sync::atomic::Ordering::AcqRel);
        }
        fn disable(&self) {}
    }

    /// #1398 review. A native child's venue `openat` installs its new
    /// descriptor from the carrier (`NativeOpenSink` ->
    /// `HostIpc::install_host_description`), never through a host FileTable.
    /// With the kernel's own IPC authority, as production builds it, every
    /// such number must be at or below the carrier word the EL1 vector's
    /// close/fstat fast return compares against before it is visible.
    #[test]
    fn native_openat_raises_the_kernel_descriptor_ceiling_before_install() {
        let lower = rootfs();
        let rootfs = carrick_vfs::rootfs::RootFs::from_immutable_host_dir(lower.path()).unwrap();
        let word = Arc::new(CeilingWord::default());
        let published = Arc::clone(&word);
        let fixture = fixture_with_owner(
            SyscallDispatcher::with_rootfs(rootfs),
            Some(lower),
            move |context| {
                let kernel = context.kernel();
                kernel.fd_ceiling().register(published);
                kernel.ipc().unwrap()
            },
        );
        let ceiling = || word.0.load(std::sync::atomic::Ordering::Acquire);
        assert_eq!(ceiling(), 3, "the root's FileTable published fd 3");
        let authority = authority_of(&fixture.dispatcher);
        for expected in 4..9 {
            let open = record(
                fixture.table,
                HostFileOp::Openat,
                FDCWD,
                [0; 4],
                b"/lib/libc.so.6",
                0,
            );
            let (fd, _) = fixture.result(Some(&authority), open);
            assert_eq!(fd, expected);
            assert!(
                i64::from(ceiling()) >= fd,
                "native openat fd {fd} is live above the vector's ceiling {}",
                ceiling()
            );
        }
    }

    #[test]
    fn host_root_resources_open_and_reopen_only_in_the_ring_namespace() {
        let lower = rootfs();
        let rootfs = carrick_vfs::rootfs::RootFs::from_immutable_host_dir(lower.path()).unwrap();
        let fixture = fixture_with_owner(
            SyscallDispatcher::with_rootfs(rootfs),
            Some(lower),
            |context| context.kernel().ipc().unwrap(),
        );
        let context = fixture.dispatcher.capture_one_task_context().unwrap();
        let resources = super::super::resources::HostRootResources::capture(&context);
        context.resources().fs_context().set_cwd("/usr/lib".into());
        let [authority, index, generation] = fixture.table;
        let table = fd::TableId::from_raw(fd::RawTableId {
            authority,
            index,
            generation,
        });
        for _ in 0..3 {
            let mut open = record(
                fixture.table,
                HostFileOp::Openat,
                FDCWD,
                [0; 4],
                b"libc.so.6",
                0,
            );
            fixture
                .dispatcher
                .serve_host_root_file(&resources, &mut open, None)
                .unwrap();
            let opened = host_file::reply(&open).unwrap().result;
            assert_eq!(opened, 4);
            assert!(
                context
                    .resources()
                    .files()
                    .slot(FileSlotNumber::for_open_fd(4).unwrap())
                    .is_none()
            );
            let region = fixture.owner.region();
            let ring = region.fd(crate::el1_zone::HostLockWait);
            let released = ring.close(table, fd::Fd(4)).unwrap().unwrap();
            fixture.owner.release(released.backing).unwrap();
        }
    }

    /// The loader's sequence: access, open through the usrmerge symlink,
    /// read, fstat, close-by-release. The new fd is the caller's lowest free
    /// descriptor in its own table.
    #[test]
    fn native_open_read_and_fstat_serve_the_loader_through_one_vfs() {
        let fixture = rootfs_fixture();
        let authority = authority_of(&fixture.dispatcher);
        let access = |path: &[u8]| {
            fixture
                .result(
                    Some(&authority),
                    record(
                        fixture.table,
                        HostFileOp::Faccessat,
                        FDCWD,
                        [4, 0, 0, 0],
                        path,
                        0,
                    ),
                )
                .0
        };
        assert_eq!(
            access(b"/etc/ld.so.preload"),
            carrick_abi::LINUX_ENOENT.guest_retval()
        );
        assert_eq!(access(b"/lib/libc.so.6"), 0);

        let open = record(
            fixture.table,
            HostFileOp::Openat,
            FDCWD,
            [carrick_abi::LINUX_O_CLOEXEC, 0, 0, 0],
            b"/lib/libc.so.6",
            0,
        );
        let (fd, _) = fixture.result(Some(&authority), open);
        assert_eq!(fd, 4, "lowest free descriptor after stdio and fd 3");
        let fd = fd as i32;
        let raw = fd::RawTableId {
            authority: fixture.table[0],
            index: fixture.table[1],
            generation: fixture.table[2],
        };
        let authority_fd = fixture.owner.region();
        let authority_fd = authority_fd.fd(crate::el1_zone::HostLockWait);
        assert_eq!(
            authority_fd.getfd(fd::TableId::from_raw(raw), fd::Fd(fd)),
            Ok(true),
            "O_CLOEXEC lands in the caller's own table"
        );

        let (read, bytes) = fixture.result(
            None,
            record(fixture.table, HostFileOp::Read, fd, [0; 4], &[], 4),
        );
        assert_eq!((read, bytes.as_slice()), (4, &b"\x7fELF"[..]));
        let (read, bytes) = fixture.result(
            None,
            record(fixture.table, HostFileOp::Pread, fd, [1, 0, 0, 0], &[], 3),
        );
        assert_eq!((read, bytes.as_slice()), (3, &b"ELF"[..]));
        let (offset, _) = fixture.result(
            None,
            record(fixture.table, HostFileOp::Lseek, fd, [0, 1, 0, 0], &[], 0),
        );
        assert_eq!(offset, 4, "pread does not move the description offset");
        let (result, stat) = fixture.result(
            None,
            record(
                fixture.table,
                HostFileOp::Fstat,
                fd,
                [0; 4],
                &[],
                carrick_personality_linux::native_host_file::LINUX_STAT_BYTES,
            ),
        );
        assert_eq!(result, 0);
        let size = i64::from_le_bytes(stat[48..56].try_into().unwrap());
        assert_eq!(size, b"\x7fELF-libc-bytes".len() as i64, "st_size");

        // The ring's close releases the last reference: the host resource
        // goes with it.
        let before = fixture.owner.retained_host_resources();
        let released = authority_fd
            .close(fd::TableId::from_raw(raw), fd::Fd(fd))
            .unwrap()
            .unwrap();
        fixture.owner.release(released.backing).unwrap();
        assert_eq!(fixture.owner.retained_host_resources(), before - 1);
    }

    /// #1503: `statx(fd, "", AT_EMPTY_PATH)` of a venue-opened file. The ring
    /// stages it as a `Statx` record naming the descriptor with an empty
    /// path (a path op, so the record carries the caller's access context).
    /// The carrier must stat the pinned descriptor, exactly as `fstat`; it
    /// used to resolve the empty path against `AT_FDCWD`, which reached for a
    /// host file table the native scope does not have and killed the carrier
    /// ("file-table access escaped its captured KernelContext scope").
    #[test]
    fn native_statx_of_a_descriptor_is_its_fstat() {
        let fixture = rootfs_fixture();
        let authority = authority_of(&fixture.dispatcher);
        let open = record(
            fixture.table,
            HostFileOp::Openat,
            FDCWD,
            [carrick_abi::LINUX_O_CLOEXEC, 0, 0, 0],
            b"/lib/libc.so.6",
            0,
        );
        let (fd, _) = fixture.result(Some(&authority), open);
        assert!(fd >= 0, "open: {fd}");
        let fd = fd as i32;
        let statx_bytes = carrick_personality_linux::native_host_file::LINUX_STATX_BYTES;
        let statx = |flags: u32, fd: i32| {
            let mut bytes = vec![0u8; host_file::record_len(0, statx_bytes).unwrap()];
            host_file::encode(
                &mut bytes,
                HostFileHeader {
                    op: HostFileOp::Statx,
                    table: fixture.table,
                    fd,
                    flags,
                    args: [0x0fff, 0, 0, 0],
                },
                &[],
                statx_bytes,
            )
            .unwrap();
            fixture.result(Some(&authority), bytes)
        };
        let (result, bytes) = statx(carrick_abi::LINUX_AT_EMPTY_PATH as u32, fd);
        assert_eq!(result, 0, "statx(fd, \"\", AT_EMPTY_PATH)");
        let size = u64::from_le_bytes(bytes[40..48].try_into().unwrap());
        assert_eq!(size, b"\x7fELF-libc-bytes".len() as u64, "stx_size");
        let ino = u64::from_le_bytes(bytes[32..40].try_into().unwrap());
        let (result, stat) = fixture.result(
            None,
            record(
                fixture.table,
                HostFileOp::Fstat,
                fd,
                [0; 4],
                &[],
                carrick_personality_linux::native_host_file::LINUX_STAT_BYTES,
            ),
        );
        assert_eq!(result, 0);
        assert_eq!(
            ino,
            u64::from_le_bytes(stat[8..16].try_into().unwrap()),
            "statx and fstat name one inode"
        );
        // A closed descriptor is EBADF, as Linux, never a path lookup.
        let (result, _) = statx(carrick_abi::LINUX_AT_EMPTY_PATH as u32, 9);
        assert_eq!(result, carrick_abi::LINUX_EBADF.guest_retval());
    }

    /// `fexecve` from a native process (#1530) executes the open file, never
    /// its name: the exec source is the pinned description's own object. A
    /// replacement of the path after the open must not change what runs (a
    /// re-resolution would load the replacement's bytes).
    #[test]
    fn native_fexecve_source_is_the_open_file_not_its_path() {
        let fixture = rootfs_fixture();
        let authority = authority_of(&fixture.dispatcher);
        let open = record(
            fixture.table,
            HostFileOp::Openat,
            FDCWD,
            [carrick_abi::LINUX_O_CLOEXEC, 0, 0, 0],
            b"/lib/libc.so.6",
            0,
        );
        let (fd, _) = fixture.result(Some(&authority), open);
        assert!(fd >= 0, "open: {fd}");
        // Replace the file at that path after the open: a new inode with
        // different bytes takes the name.
        let lower = fixture._rootfs.as_ref().unwrap().path();
        let target = lower.join("usr/lib/libc.so.6");
        let replacement = lower.join("usr/lib/libc.so.6.new");
        std::fs::write(&replacement, b"\x7fELF-REPLACED").unwrap();
        std::fs::rename(&replacement, &target).unwrap();

        let source =
            |fd| super::native_descriptor_exec_source_in(&fixture.owner, fixture.table, fd);
        let bytes = source(fd as i32)
            .expect("the open file's exec source")
            .read_all()
            .unwrap();
        assert_eq!(
            bytes, b"\x7fELF-libc-bytes",
            "fexecve must run the opened file, never the replacement at its path"
        );
        assert_eq!(source(9).map(|_| ()), Err(carrick_abi::LINUX_EBADF));
        assert_eq!(source(-1).map(|_| ()), Err(carrick_abi::LINUX_EBADF));
    }

    /// The ring answers `fstat`/`statx` of its in-zone pipes itself; those
    /// bytes are exactly what the dispatcher reports for its own pipe ends,
    /// because both encode one shared `LinuxStatFields` with the exact
    /// live pipe incarnation's identity.
    #[test]
    fn in_zone_pipe_stat_matches_the_dispatchers_pipe_record() {
        let dispatcher = SyscallDispatcher::new();
        let pipe = super::super::fd_table::InMemoryPipeTestFixture::new(1, 4096);
        let object = match &*pipe.read.inspect().expect("reader description") {
            super::super::fd_table::OpenDescription::PipeReader { pipe, .. } => pipe.ipc_object(),
            _ => unreachable!(),
        };
        let fields =
            carrick_abi::LinuxPipeIdentity::new(object.index(), object.generation()).stat_fields();
        for end in [&pipe.read, &pipe.write] {
            let record = dispatcher
                .fs_view()
                .description_stat_record(end, None)
                .unwrap();
            assert_eq!(
                super::super::format_stat::linux_stat(&record).as_bytes(),
                carrick_abi::LinuxStat::from_fields(&fields).as_bytes(),
            );
            assert_eq!(
                super::super::format_stat::linux_statx(&record).as_bytes(),
                carrick_abi::LinuxStatx::from_fields(&fields).as_bytes(),
            );
        }
    }

    /// One path: the venue's read, pread, lseek and getdents run the
    /// dispatcher's own description cores, so a native process sees exactly
    /// what the dispatcher's own syscalls return for the same file.
    #[test]
    fn native_reads_equal_the_dispatchers_own_syscalls() {
        let mut fixture = rootfs_fixture();
        let authority = authority_of(&fixture.dispatcher);
        let venue_open = |fixture: &Fixture, path: &[u8], flags: u64| {
            fixture
                .result(
                    Some(&authority),
                    record(
                        fixture.table,
                        HostFileOp::Openat,
                        FDCWD,
                        [flags, 0, 0, 0],
                        path,
                        0,
                    ),
                )
                .0 as i32
        };
        let venue = |fixture: &Fixture, op: HostFileOp, fd: i32, args: [u64; 4], cap: usize| {
            fixture.result(None, record(fixture.table, op, fd, args, &[], cap))
        };
        // The dispatcher's own syscalls on its own task, same rootfs.
        const BASE: u64 = 0x4_0000;
        let reporter = crate::compat::CompatReporter::default();
        let own = |fixture: &mut Fixture, nr: u64, args: [u64; 6], path: &[u8]| {
            let mut memory = super::super::outcome::LinearMemory::new(BASE, vec![0u8; 0x2000]);
            memory.bytes[..path.len()].copy_from_slice(path);
            let context = fixture.dispatcher.capture_one_task_context().unwrap();
            let outcome = fixture
                .dispatcher
                .dispatch(
                    &context,
                    crate::dispatch::SyscallRequest::new(nr, crate::compat::SyscallArgs(args)),
                    &mut memory,
                    &reporter,
                )
                .unwrap();
            let value = match outcome {
                DispatchOutcome::Returned { value } => value,
                DispatchOutcome::Errno { errno } => errno.guest_retval(),
                other => panic!("unexpected outcome {other:?}"),
            };
            // Byte results land at BASE + 0x1000 (the `buf` below).
            let len = usize::try_from(value).unwrap_or(0).min(0x1000);
            (value, memory.bytes[0x1000..0x1000 + len].to_vec())
        };
        let (own_fd, _) = own(
            &mut fixture,
            56,
            [FDCWD as u64, BASE, 0, 0, 0, 0],
            b"/lib/libc.so.6\0",
        );
        assert!(own_fd >= 0, "dispatcher openat: {own_fd}");
        let fd = venue_open(&fixture, b"/lib/libc.so.6", 0);
        assert!(fd >= 0, "venue openat: {fd}");
        let buf = BASE + 0x1000;
        let steps: [(HostFileOp, u64, [u64; 4], [u64; 6]); 5] = [
            (
                HostFileOp::Read,
                63,
                [0; 4],
                [own_fd as u64, buf, 4, 0, 0, 0],
            ),
            (
                HostFileOp::Pread,
                67,
                [1, 0, 0, 0],
                [own_fd as u64, buf, 3, 1, 0, 0],
            ),
            (
                HostFileOp::Lseek,
                62,
                [2, 0, 0, 0],
                [own_fd as u64, 2, 0, 0, 0, 0],
            ),
            (
                HostFileOp::Read,
                63,
                [0; 4],
                [own_fd as u64, buf, 64, 0, 0, 0],
            ),
            (
                HostFileOp::Read,
                63,
                [0; 4],
                [own_fd as u64, buf, 64, 0, 0, 0],
            ),
        ];
        for (op, nr, venue_args, own_args) in steps {
            let cap = match op {
                HostFileOp::Lseek => 0,
                _ => own_args[2] as usize,
            };
            let native = venue(&fixture, op, fd, venue_args, cap);
            let mut dispatcher = own(&mut fixture, nr, own_args, b"");
            if op == HostFileOp::Lseek {
                dispatcher.1.clear();
            }
            assert_eq!(native, dispatcher, "{op:?}");
        }

        // getdents64 on a directory: identical record bytes.
        let dir = venue_open(&fixture, b"/usr/lib", carrick_abi::LINUX_O_DIRECTORY);
        let (own_dir, _) = own(
            &mut fixture,
            56,
            [FDCWD as u64, BASE, carrick_abi::LINUX_O_DIRECTORY, 0, 0, 0],
            b"/usr/lib\0",
        );
        let native = venue(&fixture, HostFileOp::Getdents64, dir, [0; 4], 512);
        let dispatcher = own(&mut fixture, 61, [own_dir as u64, buf, 512, 0, 0, 0], b"");
        assert!(native.0 > 0, "a listing: {native:?}");
        assert_eq!(native, dispatcher, "getdents64");
    }

    /// Witness for the authority binding: a relative path resolves against
    /// the CALLER's filesystem context carried in its authority, never the
    /// serving dispatcher's own task.
    #[test]
    fn native_relative_open_resolves_with_the_callers_cwd() {
        let fixture = rootfs_fixture();
        let lower = rootfs();
        let caller = SyscallDispatcher::with_rootfs(
            carrick_vfs::rootfs::RootFs::from_immutable_host_dir(lower.path()).unwrap(),
        );
        caller.set_cwd("/usr/lib");
        let caller_authority = authority_of(&caller);
        let own_authority = authority_of(&fixture.dispatcher);
        let open = || {
            record(
                fixture.table,
                HostFileOp::Openat,
                FDCWD,
                [0; 4],
                b"libc.so.6",
                0,
            )
        };
        assert!(fixture.result(Some(&caller_authority), open()).0 >= 0);
        assert_eq!(
            fixture.result(Some(&own_authority), open()).0,
            carrick_abi::LINUX_ENOENT.guest_retval(),
            "the serving task's cwd (/) is not the caller's"
        );
    }

    #[test]
    fn native_directory_listing_and_unserved_opens() {
        let fixture = rootfs_fixture();
        let authority = authority_of(&fixture.dispatcher);
        let open = |path: &[u8], flags: u64| {
            fixture
                .result(
                    Some(&authority),
                    record(
                        fixture.table,
                        HostFileOp::Openat,
                        FDCWD,
                        [flags, 0, 0, 0],
                        path,
                        0,
                    ),
                )
                .0
        };
        let dir = open(b"/usr", carrick_abi::LINUX_O_DIRECTORY) as i32;
        assert!(dir >= 0);
        let (len, records) = fixture.result(
            None,
            record(
                fixture.table,
                HostFileOp::Getdents64,
                dir,
                [0; 4],
                &[],
                4096,
            ),
        );
        assert!(len > 0);
        let names: Vec<String> = dirent_names(&records);
        assert_eq!(names, [".", "..", "lib"]);
        let (len, _) = fixture.result(
            None,
            record(
                fixture.table,
                HostFileOp::Getdents64,
                dir,
                [0; 4],
                &[],
                4096,
            ),
        );
        assert_eq!(len, 0, "end of directory");
        assert_eq!(
            open(b"/etc/ld.so.cache", carrick_abi::LINUX_O_DIRECTORY),
            carrick_abi::LINUX_ENOTDIR.guest_retval()
        );
        // Write access is served (the open path is the dispatcher's own);
        // a caller-relative synthetic tree is still refused exactly.
        assert!(open(b"/etc/ld.so.cache", carrick_abi::LINUX_O_WRONLY) >= 0);
        let mut proc = record(
            fixture.table,
            HostFileOp::Openat,
            FDCWD,
            [0; 4],
            b"/proc/self/status",
            0,
        );
        assert_eq!(
            fixture.serve(Some(&authority), &mut proc),
            Err(NativeHostFileRefusal)
        );
    }

    impl Fixture {
        fn venue_open(&self, authority: &CallerAccess, path: &[u8], flags: u64, mode: u64) -> i64 {
            self.result(
                Some(authority),
                record(
                    self.table,
                    HostFileOp::Openat,
                    FDCWD,
                    [flags, mode, 0, 0],
                    path,
                    0,
                ),
            )
            .0
        }
        /// A write from a native caller whose ring stamped an unlimited
        /// `RLIMIT_FSIZE`.
        fn venue_write(&self, fd: i64, bytes: &[u8]) -> i64 {
            self.result(None, self.stamped_write(fd, UNLIMITED, bytes))
                .0
        }
        fn stamped_write(&self, fd: i64, file_size_limit: u64, bytes: &[u8]) -> Vec<u8> {
            record(
                self.table,
                HostFileOp::Write,
                fd as i32,
                [file_size_limit, 0, 0, 0],
                bytes,
                0,
            )
        }
        /// The whole file, read back through a fresh read-only venue open.
        fn venue_contents(&self, authority: &CallerAccess, path: &[u8]) -> Vec<u8> {
            let fd = self.venue_open(authority, path, carrick_abi::LINUX_O_RDONLY, 0);
            assert!(fd >= 0, "reopen {:?}: {fd}", String::from_utf8_lossy(path));
            let (read, bytes) = self.result(
                None,
                record(self.table, HostFileOp::Read, fd as i32, [0; 4], &[], 4096),
            );
            assert!(read >= 0, "read back: {read}");
            bytes
        }
        fn ring_fd(&self) -> fd::TableId {
            fd::TableId::from_raw(fd::RawTableId {
                authority: self.table[0],
                index: self.table[1],
                generation: self.table[2],
            })
        }
    }

    /// The root's own `openat(2)` through its host task.
    fn root_openat(dispatcher: &mut SyscallDispatcher, path: &[u8], flags: u64) -> i64 {
        const BASE: u64 = 0x4_0000;
        let mut memory = super::super::outcome::LinearMemory::new(BASE, vec![0u8; 0x1000]);
        memory.bytes[..path.len()].copy_from_slice(path);
        let context = dispatcher.capture_one_task_context().unwrap();
        let reporter = crate::compat::CompatReporter::default();
        match dispatcher
            .dispatch(
                &context,
                crate::dispatch::SyscallRequest::new(
                    56,
                    crate::compat::SyscallArgs([FDCWD as u64, BASE, flags, 0o644, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap()
        {
            DispatchOutcome::Returned { value } => value,
            DispatchOutcome::Errno { errno } => errno.guest_retval(),
            other => panic!("unexpected outcome {other:?}"),
        }
    }

    const UNLIMITED: u64 = carrick_abi::LINUX_RLIM_INFINITY;

    const CREATE: u64 =
        carrick_abi::LINUX_O_WRONLY | carrick_abi::LINUX_O_CREAT | carrick_abi::LINUX_O_TRUNC;

    /// `echo x > /tmp/f` in a forked child: create, write, and the bytes
    /// are the file's, through either writable upper.
    #[test]
    fn native_create_write_lands_the_bytes() {
        for upper in [Upper::Memory, Upper::Host] {
            let fixture = writable_fixture(upper);
            let authority = authority_of(&fixture.dispatcher);
            let fd = fixture.venue_open(&authority, b"/tmp/f", CREATE, 0o644);
            assert!(fd >= 0, "{upper:?}: create: {fd}");
            let ring = fixture.owner.region();
            let ring = ring.fd(crate::el1_zone::HostLockWait);
            let (access, _) = ring.getfl(fixture.ring_fd(), fd::Fd(fd as i32)).unwrap();
            assert_eq!(access, fd::AccessMode::WriteOnly, "{upper:?}");
            assert_eq!(fixture.venue_write(fd, b"hello "), 6, "{upper:?}");
            // The description offset advances: the second write follows.
            assert_eq!(fixture.venue_write(fd, b"world\n"), 6, "{upper:?}");
            assert_eq!(
                fixture.venue_contents(&authority, b"/tmp/f"),
                b"hello world\n",
                "{upper:?}"
            );
        }
    }

    /// `: > /dev/null` and `cmd >/dev/null` in a forked child.
    #[test]
    fn native_dev_null_opens_write_only_and_swallows_writes() {
        let fixture = writable_fixture(Upper::Memory);
        let authority = authority_of(&fixture.dispatcher);
        let fd = fixture.venue_open(&authority, b"/dev/null", CREATE, 0o666);
        assert!(fd >= 0, "open /dev/null: {fd}");
        let ring = fixture.owner.region();
        let ring = ring.fd(crate::el1_zone::HostLockWait);
        let (access, _) = ring.getfl(fixture.ring_fd(), fd::Fd(fd as i32)).unwrap();
        assert_eq!(access, fd::AccessMode::WriteOnly);
        assert_eq!(fixture.venue_write(fd, b"discarded"), 9);
    }

    /// #3695 through the production venue entry: the threads of one native
    /// process `open("/dev/null")` at once (Go's `go build` does, from as
    /// many threads as it has CPUs), so several meet `NeedsBacking` on their
    /// one shared ring table together. Every open gets its own descriptor
    /// and none answers ENOMEM: a thread that loses the growth race finds
    /// its demand already met and reruns its install. Red with the host's
    /// pre-fix second grower restored: the loser's extent was refused and
    /// the open answered -12. The lost-race arm of the shared grower is
    /// witnessed deterministically by
    /// `el1_ipc::tests::serial_host_el1_ipc_lost_growth_race_is_not_enomem`.
    #[test]
    fn native_concurrent_opens_of_one_process_never_answer_enomem() {
        const THREADS: usize = 8;
        const PER_THREAD: usize = 48;
        const ROUNDS: usize = 16;
        for round in 0..ROUNDS {
            let fixture = writable_fixture(Upper::Memory);
            let authority = authority_of(&fixture.dispatcher);
            let start = std::sync::Barrier::new(THREADS);
            let opened: Vec<i64> = std::thread::scope(|scope| {
                let workers: Vec<_> = (0..THREADS)
                    .map(|_| {
                        scope.spawn(|| {
                            start.wait();
                            (0..PER_THREAD)
                                .map(|_| fixture.venue_open(&authority, b"/dev/null", 0, 0))
                                .collect::<Vec<_>>()
                        })
                    })
                    .collect();
                workers
                    .into_iter()
                    .flat_map(|worker| worker.join().unwrap())
                    .collect()
            });
            assert!(
                !opened.contains(&-12),
                "round {round}: a concurrent open answered ENOMEM: {opened:?}"
            );
            let mut numbers = opened.clone();
            numbers.sort_unstable();
            numbers.dedup();
            assert!(
                numbers.len() == THREADS * PER_THREAD && numbers[0] >= 0,
                "round {round}: every open gets its own descriptor: {opened:?}"
            );
        }
    }

    /// `>>`: `O_APPEND` writes land at the end, whatever the offset.
    #[test]
    fn native_append_appends() {
        for upper in [Upper::Memory, Upper::Host] {
            let fixture = writable_fixture(upper);
            let authority = authority_of(&fixture.dispatcher);
            let fd = fixture.venue_open(&authority, b"/tmp/log", CREATE, 0o644);
            assert_eq!(fixture.venue_write(fd, b"abc"), 3, "{upper:?}");
            let append = carrick_abi::LINUX_O_WRONLY | carrick_abi::LINUX_O_APPEND;
            let fd = fixture.venue_open(&authority, b"/tmp/log", append, 0);
            assert!(fd >= 0, "{upper:?}: append open: {fd}");
            let ring = fixture.owner.region();
            let ring = ring.fd(crate::el1_zone::HostLockWait);
            let (_, status) = ring.getfl(fixture.ring_fd(), fd::Fd(fd as i32)).unwrap();
            assert!(status.append, "{upper:?}: F_GETFL reports O_APPEND");
            assert_eq!(fixture.venue_write(fd, b"de"), 2, "{upper:?}");
            assert_eq!(
                fixture.venue_contents(&authority, b"/tmp/log"),
                b"abcde",
                "{upper:?}"
            );
        }
    }

    /// The root's own `write(2)` through an `O_APPEND` descriptor of an
    /// in-memory upper file lands at the end, as Linux's does: the write
    /// core the venue shares with the root.
    #[test]
    fn root_append_write_lands_at_the_end_of_an_in_memory_file() {
        let mut fixture = writable_fixture(Upper::Memory);
        let write = |dispatcher: &mut SyscallDispatcher, fd: i64, bytes: &[u8]| {
            const BASE: u64 = 0x4_0000;
            let mut memory = super::super::outcome::LinearMemory::new(BASE, bytes.to_vec());
            let context = dispatcher.capture_one_task_context().unwrap();
            let reporter = crate::compat::CompatReporter::default();
            let args = [fd as u64, BASE, bytes.len() as u64, 0, 0, 0];
            dispatcher
                .dispatch(
                    &context,
                    crate::dispatch::SyscallRequest::new(64, crate::compat::SyscallArgs(args)),
                    &mut memory,
                    &reporter,
                )
                .unwrap()
        };
        let fd = root_openat(&mut fixture.dispatcher, b"/tmp/log\0", CREATE);
        assert_eq!(
            write(&mut fixture.dispatcher, fd, b"abc"),
            DispatchOutcome::Returned { value: 3 }
        );
        let append = carrick_abi::LINUX_O_WRONLY | carrick_abi::LINUX_O_APPEND;
        let fd = root_openat(&mut fixture.dispatcher, b"/tmp/log\0", append);
        assert_eq!(
            write(&mut fixture.dispatcher, fd, b"de"),
            DispatchOutcome::Returned { value: 2 }
        );
        let authority = authority_of(&fixture.dispatcher);
        assert_eq!(fixture.venue_contents(&authority, b"/tmp/log"), b"abcde");
    }

    /// `O_TRUNC` of an existing lower file truncates it; `O_CREAT|O_EXCL`
    /// of an existing file is EEXIST (17).
    #[test]
    fn native_truncate_existing_and_exclusive_create() {
        for upper in [Upper::Memory, Upper::Host] {
            let fixture = writable_fixture(upper);
            let authority = authority_of(&fixture.dispatcher);
            assert_eq!(
                fixture.venue_contents(&authority, b"/etc/ld.so.cache"),
                b"cache"
            );
            let trunc = carrick_abi::LINUX_O_WRONLY | carrick_abi::LINUX_O_TRUNC;
            let fd = fixture.venue_open(&authority, b"/etc/ld.so.cache", trunc, 0);
            assert!(fd >= 0, "{upper:?}: truncate: {fd}");
            assert!(
                fixture
                    .venue_contents(&authority, b"/etc/ld.so.cache")
                    .is_empty(),
                "{upper:?}: truncated"
            );
            let excl = CREATE | carrick_abi::LINUX_O_EXCL;
            let exists = fixture.venue_open(&authority, b"/etc/ld.so.cache", excl, 0o644);
            assert_eq!(exists, -17, "{upper:?}: EEXIST");
            assert_eq!(exists, carrick_abi::LINUX_EEXIST.guest_retval());
        }
    }

    /// The root's own syscall `nr` through its host task, with `path` (if
    /// any) staged at the first argument the caller points at `BASE`.
    fn root_syscall(
        dispatcher: &mut SyscallDispatcher,
        nr: u64,
        args: [u64; 6],
        path: &[u8],
    ) -> i64 {
        const BASE: u64 = 0x4_0000;
        let mut memory = super::super::outcome::LinearMemory::new(BASE, vec![0u8; 0x1000]);
        memory.bytes[..path.len()].copy_from_slice(path);
        let context = dispatcher.capture_one_task_context().unwrap();
        let reporter = crate::compat::CompatReporter::default();
        match dispatcher
            .dispatch(
                &context,
                crate::dispatch::SyscallRequest::new(nr, crate::compat::SyscallArgs(args)),
                &mut memory,
                &reporter,
            )
            .unwrap()
        {
            DispatchOutcome::Returned { value } => value,
            DispatchOutcome::Errno { errno } => errno.guest_retval(),
            other => panic!("unexpected outcome {other:?}"),
        }
    }

    #[test]
    fn native_child_mutations_refuse_watched_targets_before_effects() {
        for upper in [Upper::Memory, Upper::Host] {
            let mut fixture = mutation_child(upper);
            let authority = authority_of(&fixture.dispatcher).in_cwd("/tmp");
            let file = fixture.venue_open(&authority, b"kept", CREATE, 0o644);
            assert_eq!(fixture.venue_write(file, b"kept"), 4);
            assert_eq!(
                fixture.child_call(
                    &authority,
                    34,
                    [FDCWD as u64, 0, 0o755, 0, 0, 0],
                    &[(1, b"kept-dir")]
                ),
                0
            );
            let inotify = root_syscall(&mut fixture.dispatcher, 26, [0; 6], &[]);
            assert!(inotify >= 0);
            assert!(
                root_syscall(
                    &mut fixture.dispatcher,
                    27,
                    [inotify as u64, 0x4_0000, 0xfff, 0, 0, 0],
                    b"/tmp\0"
                ) >= 0
            );
            for (ordinal, args, inputs) in [
                (
                    34,
                    [FDCWD as u64, 0, 0o755, 0, 0, 0],
                    vec![(1, b"new".as_slice())],
                ),
                (
                    35,
                    [FDCWD as u64, 0, 0, 0, 0, 0],
                    vec![(1, b"kept".as_slice())],
                ),
                (
                    35,
                    [FDCWD as u64, 0, 0x200, 0, 0, 0],
                    vec![(1, b"kept-dir".as_slice())],
                ),
                (
                    36,
                    [0, FDCWD as u64, 0, 0, 0, 0],
                    vec![(0, b"kept".as_slice()), (2, b"new".as_slice())],
                ),
                (
                    37,
                    [FDCWD as u64, 0, FDCWD as u64, 0, 0, 0],
                    vec![(1, b"kept".as_slice()), (3, b"new".as_slice())],
                ),
                (
                    38,
                    [FDCWD as u64, 0, FDCWD as u64, 0, 0, 0],
                    vec![(1, b"kept".as_slice()), (3, b"new".as_slice())],
                ),
                (
                    88,
                    [FDCWD as u64, 0, 0, 0, 0, 0],
                    vec![(1, b"kept".as_slice())],
                ),
                (45, [0, 1, 0, 0, 0, 0], vec![(0, b"kept".as_slice())]),
                (46, [file as u64, 1, 0, 0, 0, 0], vec![]),
            ] {
                assert_eq!(
                    fixture.child_call(&authority, ordinal, args, &inputs),
                    -38,
                    "{upper:?}: watched ordinal {ordinal}"
                );
            }
            assert_eq!(fixture.venue_contents(&authority, b"kept"), b"kept");
            assert!(fixture.venue_open(&authority, b"kept-dir", 0, 0) >= 0);
            assert_eq!(fixture.venue_open(&authority, b"new", 0, 0), -2);
        }
    }

    #[test]
    fn native_truncation_refuses_finite_or_unstamped_limits_before_resize() {
        for upper in [Upper::Memory, Upper::Host] {
            let fixture = mutation_child(upper);
            let authority = authority_of(&fixture.dispatcher);
            let file = fixture.venue_open(&authority, b"/tmp/limited-size", CREATE, 0o644);
            assert_eq!(fixture.venue_write(file, b"kept"), 4);
            for limit in [0, 4096] {
                let mut fd = record(
                    fixture.table,
                    HostFileOp::Ftruncate,
                    file as i32,
                    [1, limit, 0, 0],
                    &[],
                    0,
                );
                assert_eq!(fixture.serve(None, &mut fd), Err(NativeHostFileRefusal));
                let mut path = record(
                    fixture.table,
                    HostFileOp::Truncate,
                    FDCWD,
                    [1, limit, 0, 0],
                    b"/tmp/limited-size",
                    0,
                );
                assert_eq!(
                    fixture.serve(Some(&authority), &mut path),
                    Err(NativeHostFileRefusal)
                );
                assert_eq!(
                    fixture.venue_contents(&authority, b"/tmp/limited-size"),
                    b"kept"
                );
            }
        }
    }

    #[test]
    fn native_child_basic_filesystem_sequences_compose_through_the_public_venue() {
        let fixture = mutation_child(Upper::Host);
        let authority = authority_of(&fixture.dispatcher).in_cwd("/tmp");
        for path in [b"a".as_slice(), b"a/b", b"/x", b"/x/y", b"/x/y/z"] {
            assert_eq!(
                fixture.child_call(
                    &authority,
                    34,
                    [FDCWD as u64, 0, 0o755, 0, 0, 0],
                    &[(1, path)]
                ),
                0
            );
        }
        let (cwd, bytes) = fixture.result(
            Some(&authority),
            record(
                fixture.table,
                HostFileOp::Newfstatat,
                FDCWD,
                [0; 4],
                b"a/b",
                carrick_personality_linux::native_host_file::LINUX_STAT_BYTES + 4096,
            ),
        );
        assert_eq!(cwd, 0);
        assert_eq!(
            &bytes[carrick_personality_linux::native_host_file::LINUX_STAT_BYTES..],
            b"/tmp/a/b"
        );
        let file = fixture.venue_open(&authority, b"a.txt", CREATE, 0o644);
        assert_eq!(fixture.venue_write(file, b"abcdef"), 6);
        assert_eq!(
            fixture.child_call(&authority, 46, [file as u64, 3, 0, 0, 0, 0], &[]),
            0
        );
        assert_eq!(fixture.venue_contents(&authority, b"a.txt"), b"abc");
        assert_eq!(
            fixture.child_call(
                &authority,
                38,
                [FDCWD as u64, 0, FDCWD as u64, 0, 0, 0],
                &[(1, b"a.txt"), (3, b"b.txt")]
            ),
            0
        );
        assert_eq!(fixture.venue_contents(&authority, b"b.txt"), b"abc");
        assert_eq!(fixture.venue_open(&authority, b"a.txt", 0, 0), -2);
        assert_eq!(
            fixture.child_call(
                &authority,
                37,
                [FDCWD as u64, 0, FDCWD as u64, 0, 0, 0],
                &[(1, b"b.txt"), (3, b"hard")]
            ),
            0
        );
        assert_eq!(fixture.venue_contents(&authority, b"hard"), b"abc");
        assert_eq!(
            fixture.child_call(
                &authority,
                88,
                [FDCWD as u64, 0, 0, 0, 0, 0],
                &[(1, b"b.txt")]
            ),
            0
        );
        let copied = fixture.venue_contents(&authority, b"b.txt");
        let destination = fixture.venue_open(&authority, b"copy", CREATE, 0o644);
        assert_eq!(fixture.venue_write(destination, &copied), 3);
        assert_eq!(fixture.venue_contents(&authority, b"copy"), b"abc");
        let append = fixture.venue_open(
            &authority,
            b"copy",
            carrick_abi::LINUX_O_WRONLY | carrick_abi::LINUX_O_APPEND,
            0,
        );
        assert_eq!(fixture.venue_write(append, b"def"), 3);
        assert_eq!(fixture.venue_contents(&authority, b"copy"), b"abcdef");
        assert_eq!(
            fixture.child_call(
                &authority,
                34,
                [FDCWD as u64, 0, 0o755, 0, 0, 0],
                &[(1, b"rd")]
            ),
            0
        );
        assert_eq!(
            fixture.child_call(
                &authority,
                35,
                [FDCWD as u64, 0, 0x200, 0, 0, 0],
                &[(1, b"rd")]
            ),
            0
        );
        assert_eq!(fixture.venue_open(&authority, b"rd", 0, 0), -2);
        assert_eq!(
            fixture.child_call(
                &authority,
                53,
                [FDCWD as u64, 0, 0o640, 0, 0, 0],
                &[(1, b"b.txt")]
            ),
            0,
            "chmod is served by the child's venue (#231)"
        );
    }

    /// A watch anywhere in the run (here the root's inotify watch on
    /// `/etc`) leaves a native child's read-only opens served, as before
    /// write opens were: the open and its reads work, without the events a
    /// host task's open would raise. A write or create open, which no
    /// earlier venue served, stays refused while a watch exists.
    #[test]
    fn native_read_only_open_is_served_while_a_watch_exists() {
        let mut fixture = writable_fixture(Upper::Memory);
        let authority = authority_of(&fixture.dispatcher);
        let inotify = root_syscall(&mut fixture.dispatcher, 26, [0; 6], &[]);
        assert!(inotify >= 0, "inotify_init1: {inotify}");
        const BASE: u64 = 0x4_0000;
        let watch = root_syscall(
            &mut fixture.dispatcher,
            27,
            [inotify as u64, BASE, 0xfff, 0, 0, 0],
            b"/etc\0",
        );
        assert!(watch >= 0, "inotify_add_watch: {watch}");
        assert!(!fixture.dispatcher.fs.inotify_registry.is_empty());

        assert_eq!(
            fixture.venue_contents(&authority, b"/etc/ld.so.cache"),
            b"cache"
        );
        let mut create = record(
            fixture.table,
            HostFileOp::Openat,
            FDCWD,
            [CREATE, 0o644, 0, 0],
            b"/etc/new",
            0,
        );
        assert_eq!(
            fixture.serve(Some(&authority), &mut create),
            Err(NativeHostFileRefusal),
            "a create in the watched directory would owe IN_CREATE"
        );
        let mut truncate = record(
            fixture.table,
            HostFileOp::Openat,
            FDCWD,
            [
                carrick_abi::LINUX_O_WRONLY | carrick_abi::LINUX_O_TRUNC,
                0,
                0,
                0,
            ],
            b"/etc/ld.so.cache",
            0,
        );
        assert_eq!(
            fixture.serve(Some(&authority), &mut truncate),
            Err(NativeHostFileRefusal),
            "a truncate of a watched file would owe IN_MODIFY"
        );
        // A path no watch covers is created and written as without one.
        let fd = fixture.venue_open(&authority, b"/tmp/unwatched", CREATE, 0o644);
        assert!(fd >= 0, "uncovered create: {fd}");
        assert_eq!(fixture.venue_write(fd, b"ok"), 2);
        assert_eq!(fixture.venue_contents(&authority, b"/tmp/unwatched"), b"ok");
    }

    /// The writer's own `RLIMIT_FSIZE` comes from its ring's stamp, never
    /// the serving dispatcher's (unlimited here): a finite or unstamped
    /// limit refuses a regular-file write before any byte lands; an
    /// unlimited one is served. Limits never apply to stdio or a device.
    #[test]
    fn native_regular_file_writes_need_the_writers_unlimited_file_size() {
        for upper in [Upper::Memory, Upper::Host] {
            let fixture = writable_fixture(upper);
            let authority = authority_of(&fixture.dispatcher);
            let fd = fixture.venue_open(&authority, b"/tmp/limited", CREATE, 0o644);
            for limit in [4096, 0] {
                let mut write = fixture.stamped_write(fd, limit, b"bytes");
                assert_eq!(
                    fixture.serve(None, &mut write),
                    Err(NativeHostFileRefusal),
                    "{upper:?}: limit {limit}"
                );
            }
            assert!(
                fixture
                    .venue_contents(&authority, b"/tmp/limited")
                    .is_empty(),
                "{upper:?}: no byte landed"
            );
            assert_eq!(fixture.venue_write(fd, b"bytes"), 5, "{upper:?}");
            assert_eq!(
                fixture.venue_contents(&authority, b"/tmp/limited"),
                b"bytes"
            );

            let null = fixture.venue_open(&authority, b"/dev/null", CREATE, 0);
            let (written, _) = fixture.result(None, fixture.stamped_write(null, 0, b"x"));
            assert_eq!(written, 1, "{upper:?}: a device has no file-size limit");
            let (written, _) = fixture.result(None, fixture.stamped_write(1, 0, b"out"));
            assert_eq!(written, 3, "{upper:?}: nor has stdout");
        }
    }

    /// `writev(2)` through an `O_APPEND` descriptor of an in-memory upper
    /// file (musl stdio's `>>`) lands at the end, through the same write
    /// core as `write(2)`.
    #[test]
    fn root_append_writev_lands_at_the_end_of_an_in_memory_file() {
        let mut fixture = writable_fixture(Upper::Memory);
        const BASE: u64 = 0x4_0000;
        let writev = |dispatcher: &mut SyscallDispatcher, fd: i64, bytes: &[u8]| {
            let mut memory = vec![0u8; 0x1000];
            memory[..8].copy_from_slice(&(BASE + 0x100).to_le_bytes());
            memory[8..16].copy_from_slice(&(bytes.len() as u64).to_le_bytes());
            memory[0x100..0x100 + bytes.len()].copy_from_slice(bytes);
            let mut memory = super::super::outcome::LinearMemory::new(BASE, memory);
            let context = dispatcher.capture_one_task_context().unwrap();
            let reporter = crate::compat::CompatReporter::default();
            dispatcher
                .dispatch(
                    &context,
                    crate::dispatch::SyscallRequest::new(
                        66,
                        crate::compat::SyscallArgs([fd as u64, BASE, 1, 0, 0, 0]),
                    ),
                    &mut memory,
                    &reporter,
                )
                .unwrap()
        };
        let fd = root_openat(&mut fixture.dispatcher, b"/tmp/log\0", CREATE);
        assert_eq!(
            writev(&mut fixture.dispatcher, fd, b"abc"),
            DispatchOutcome::Returned { value: 3 }
        );
        let append = carrick_abi::LINUX_O_WRONLY | carrick_abi::LINUX_O_APPEND;
        let fd = root_openat(&mut fixture.dispatcher, b"/tmp/log\0", append);
        assert_eq!(
            writev(&mut fixture.dispatcher, fd, b"de"),
            DispatchOutcome::Returned { value: 2 }
        );
        let authority = authority_of(&fixture.dispatcher);
        assert_eq!(fixture.venue_contents(&authority, b"/tmp/log"), b"abcde");
    }

    /// `cmd < /dev/null`: a venue-opened synthetic device reads through the
    /// root's read core: `/dev/null` is at end of file, `/dev/zero` fills.
    #[test]
    fn native_synthetic_device_reads() {
        let fixture = writable_fixture(Upper::Memory);
        let authority = authority_of(&fixture.dispatcher);
        let rdonly = carrick_abi::LINUX_O_RDONLY;
        let null = fixture.venue_open(&authority, b"/dev/null", rdonly, 0) as i32;
        assert!(null >= 0, "open /dev/null: {null}");
        let read = |fd: i32, op: HostFileOp, args: [u64; 4]| {
            fixture.result(None, record(fixture.table, op, fd, args, &[], 8))
        };
        assert_eq!(read(null, HostFileOp::Read, [0; 4]), (0, Vec::new()));
        assert_eq!(read(null, HostFileOp::Pread, [0; 4]), (0, Vec::new()));
        let zero = fixture.venue_open(&authority, b"/dev/zero", rdonly, 0) as i32;
        assert!(zero >= 0, "open /dev/zero: {zero}");
        assert_eq!(read(zero, HostFileOp::Read, [0; 4]), (8, vec![0; 8]));
        assert_eq!(read(zero, HostFileOp::Pread, [4, 0, 0, 0]), (8, vec![0; 8]));
    }

    /// #2418: the run's injected `/etc/resolv.conf` is a mount-served
    /// synthetic file. A native caller's open of it was served but its
    /// sequential `read` was refused (counted ENOSYS), so glibc and Go saw
    /// no nameserver and fell back to loopback. As Docker does, the injection
    /// replaces an image's own file. Red before the carrier read: -38.
    #[test]
    fn native_read_serves_the_injected_resolv_conf_over_the_images() {
        let lower = rootfs();
        std::fs::write(
            lower.path().join("etc/resolv.conf"),
            b"nameserver 203.0.113.9\n",
        )
        .unwrap();
        let rootfs = carrick_vfs::rootfs::RootFs::from_immutable_host_dir(lower.path()).unwrap();
        let mut dispatcher = SyscallDispatcher::with_rootfs(rootfs);
        dispatcher.set_host_resolver_snapshot(
            &carrick_vfs::HostResolverSnapshot::from_resolv_conf("nameserver 192.0.2.53\n"),
        );
        let fixture = fixture_with(dispatcher, Some(lower));
        let authority = authority_of(&fixture.dispatcher);
        let fd = fixture.venue_open(
            &authority,
            b"/etc/resolv.conf",
            carrick_abi::LINUX_O_RDONLY,
            0,
        ) as i32;
        assert!(fd >= 0, "open /etc/resolv.conf: {fd}");
        let read = || {
            fixture.result(
                None,
                record(fixture.table, HostFileOp::Read, fd, [0; 4], &[], 4096),
            )
        };
        let (len, bytes) = read();
        assert!(len > 0, "read /etc/resolv.conf: {len}");
        let text = String::from_utf8(bytes).unwrap();
        assert!(
            text.lines().any(|line| line == "nameserver 192.0.2.53"),
            "{text:?}"
        );
        assert!(!text.contains("203.0.113.9"), "{text:?}");
        assert_eq!(len as usize, text.len());
        // The description's offset advanced: the next read is end of file.
        assert_eq!(read(), (0, Vec::new()));
    }

    /// #2418, the type half: the carrier read serves a synthetic file only
    /// when its description is a `Blob`. The root's own `/proc/<pid>/mem`
    /// and `/proc/<pid>/pagemap`, opened through the production open, carry
    /// the proc mount's `ProcAddressSpace` origin; their carrier read renders
    /// no address space and is refused, never served as an empty blob. Red
    /// with the proc mount typing them `Blob`: a 0-byte reply.
    #[test]
    fn native_read_refuses_a_proc_address_space_description_by_type() {
        let mut fixture = rootfs_fixture();
        let files = fixture
            .dispatcher
            .capture_one_task_context()
            .unwrap()
            .resources()
            .files();
        for path in [&b"/proc/self/mem\0"[..], b"/proc/self/pagemap\0"] {
            let name = String::from_utf8_lossy(&path[..path.len() - 1]);
            let fd = root_openat(&mut fixture.dispatcher, path, carrick_abi::LINUX_O_RDONLY);
            assert!(fd >= 0, "root open {name}: {fd}");
            let description = files
                .slot(FileSlotNumber::for_open_fd(fd as i32).unwrap())
                .unwrap()
                .description();
            let header = HostFileHeader {
                op: HostFileOp::Read,
                table: fixture.table,
                fd: fd as i32,
                flags: 0,
                args: [0; 4],
            };
            assert!(
                matches!(
                    fixture
                        .dispatcher
                        .native_read_into_record(header, &description, 64),
                    Served::Refused
                ),
                "{name}: a carrier read is refused"
            );
            assert!(
                description.inspect_kind(|open| matches!(
                    open,
                    super::super::fd_table::OpenDescription::SyntheticFile {
                        origin: carrick_vfs::SyntheticOrigin::ProcAddressSpace,
                        ..
                    }
                )) == Some(true),
                "{name}: the proc mount types it"
            );
        }
    }

    /// What only a host task's open may hold stays refused for a native
    /// caller, before the mount acts: a terminal end (no pty is allocated)
    /// and the opener's own `/proc` view. Mount-served opens a native caller
    /// may hold still meet `O_DIRECTORY` before a descriptor exists.
    #[test]
    fn native_opens_that_need_a_host_task_stay_refused() {
        let fixture = writable_fixture(Upper::Memory);
        let authority = authority_of(&fixture.dispatcher);
        let refused = |path: &[u8], flags: u64| {
            let mut open = record(
                fixture.table,
                HostFileOp::Openat,
                FDCWD,
                [flags, 0, 0, 0],
                path,
                0,
            );
            assert_eq!(
                fixture.serve(Some(&authority), &mut open),
                Err(NativeHostFileRefusal),
                "{}",
                String::from_utf8_lossy(path)
            );
        };
        let rdwr = carrick_abi::LINUX_O_RDWR;
        refused(b"/dev/ptmx", rdwr);
        refused(b"/dev/pts/ptmx", rdwr);
        refused(b"/dev/tty", rdwr);
        refused(b"/proc/self/status", carrick_abi::LINUX_O_RDONLY);
        refused(b"/sys/kernel/mm", carrick_abi::LINUX_O_RDONLY);
        assert_eq!(
            fixture.dispatcher.fs.pty_table.lock().slave_name(0),
            None,
            "no pty was allocated for a refused open"
        );
        let directory = carrick_abi::LINUX_O_RDONLY | carrick_abi::LINUX_O_DIRECTORY;
        assert!(fixture.venue_open(&authority, b"/dev", directory, 0) >= 0);
        assert_eq!(
            fixture.venue_open(&authority, b"/dev/null", directory, 0),
            carrick_abi::LINUX_ENOTDIR.guest_retval()
        );
    }

    /// #3834: `OpenSink::Native` serves every `/proc` node that
    /// `ProcVfs::open_needs_caller_task` classifies as not task-relative
    /// (with no per-name allow-list), so `/proc/modules`, `/proc/version`,
    /// `/proc/filesystems`, `/proc/cpuinfo` (respecting `reported_arch()`),
    /// and kernel-wide `/proc/sys/...` leaves open and read identically to a
    /// host task, while task- and namespace-relative subtrees (`/proc`,
    /// `/proc/self/status`, `/proc/1/status`, `/proc/net/tcp`,
    /// `/proc/sysvipc/shm`, `/proc/sys/kernel/hostname`) stay refused.
    #[test]
    fn native_open_and_read_proc_modules_matches_host_task_and_refuses_proc_self() {
        for native_x86 in [false, true] {
            let mut fixture = writable_fixture(Upper::Memory);
            fixture.dispatcher.proc.lock().native_x86_64 = native_x86;
            let authority = authority_of(&fixture.dispatcher);
            let files = fixture
                .dispatcher
                .capture_one_task_context()
                .unwrap()
                .resources()
                .files();

            let read_native = |fixture: &Fixture, path: &[u8]| -> Vec<u8> {
                let fd = fixture.venue_open(&authority, path, carrick_abi::LINUX_O_RDONLY, 0);
                let name = String::from_utf8_lossy(path);
                assert!(fd >= 0, "native_x86={native_x86} open {name} failed: {fd}");
                let (read, bytes) = fixture.result(
                    None,
                    record(
                        fixture.table,
                        HostFileOp::Read,
                        fd as i32,
                        [0; 4],
                        &[],
                        8192,
                    ),
                );
                assert_eq!(read as usize, bytes.len(), "{name}: read length");
                bytes
            };

            let read_host_task = |dispatcher: &mut SyscallDispatcher, path_nul: &[u8]| -> Vec<u8> {
                let fd = root_openat(dispatcher, path_nul, carrick_abi::LINUX_O_RDONLY);
                let name = String::from_utf8_lossy(&path_nul[..path_nul.len() - 1]);
                assert!(fd >= 0, "host open {name} failed: {fd}");
                let description = files
                    .slot(FileSlotNumber::for_open_fd(fd as i32).unwrap())
                    .unwrap()
                    .description();
                let mut host_bytes = Vec::new();
                assert_eq!(
                    description.inspect_kind(|open| {
                        if let super::super::fd_table::OpenDescription::SyntheticFile {
                            contents,
                            ..
                        } = open
                        {
                            host_bytes = contents.clone();
                            true
                        } else {
                            false
                        }
                    }),
                    Some(true),
                    "{name}: expected SyntheticFile description"
                );
                host_bytes
            };

            for (path, path_nul) in [
                (&b"/proc/modules"[..], &b"/proc/modules\0"[..]),
                (b"/proc/version", b"/proc/version\0"),
                (b"/proc/filesystems", b"/proc/filesystems\0"),
                (b"/proc/cpuinfo", b"/proc/cpuinfo\0"),
                (
                    b"/proc/sys/kernel/osrelease",
                    b"/proc/sys/kernel/osrelease\0",
                ),
            ] {
                let name = String::from_utf8_lossy(path);
                let native_bytes = read_native(&fixture, path);
                let host_bytes = read_host_task(&mut fixture.dispatcher, path_nul);
                assert_eq!(
                    native_bytes, host_bytes,
                    "native_x86={native_x86} {name} bytes must match host task exactly"
                );
                if path == b"/proc/modules" {
                    assert!(native_bytes.is_empty(), "/proc/modules is empty");
                } else {
                    assert!(!native_bytes.is_empty(), "{name} must be non-empty");
                }
                if path == b"/proc/cpuinfo" {
                    let text = String::from_utf8_lossy(&native_bytes);
                    if native_x86 {
                        assert!(
                            text.contains("vendor_id"),
                            "x86 /proc/cpuinfo must report x86_64 block: {text}"
                        );
                    } else {
                        assert!(
                            text.contains("CPU implementer"),
                            "arm64 /proc/cpuinfo must report aarch64 block: {text}"
                        );
                    }
                }
            }

            assert_eq!(
                fixture.venue_open(&authority, b"/proc/modules", carrick_abi::LINUX_O_WRONLY, 0),
                carrick_abi::LINUX_EACCES.guest_retval(),
                "/proc/modules stays read-only"
            );
            assert_eq!(
                fixture.venue_open(&authority, b"/proc/version", carrick_abi::LINUX_O_WRONLY, 0),
                carrick_abi::LINUX_EACCES.guest_retval(),
                "/proc/version stays read-only"
            );
            assert_eq!(
                fixture.venue_open(
                    &authority,
                    b"/proc/sys/kernel/osrelease",
                    carrick_abi::LINUX_O_WRONLY,
                    0,
                ),
                carrick_abi::LINUX_EROFS.guest_retval(),
                "sysctl leaves stay EROFS"
            );
            assert_eq!(
                fixture.venue_open(
                    &authority,
                    b"/proc/modules",
                    carrick_abi::LINUX_O_RDONLY | carrick_abi::LINUX_O_DIRECTORY,
                    0,
                ),
                carrick_abi::LINUX_ENOTDIR.guest_retval(),
                "/proc/modules is not a directory"
            );

            // Negative witnesses: task- and namespace-relative `/proc` nodes
            // stay refused before any side effect.
            for refused_path in [
                &b"/proc"[..],
                b"/proc/self/status",
                b"/proc/thread-self/status",
                b"/proc/1/status",
                b"/proc/net/tcp",
                b"/proc/sysvipc/shm",
                b"/proc/sys/kernel/hostname",
            ] {
                let mut open_rec = record(
                    fixture.table,
                    HostFileOp::Openat,
                    FDCWD,
                    [carrick_abi::LINUX_O_RDONLY, 0, 0, 0],
                    refused_path,
                    0,
                );
                assert_eq!(
                    fixture.serve(Some(&authority), &mut open_rec),
                    Err(NativeHostFileRefusal),
                    "native_x86={native_x86} {} must stay refused for native callers",
                    String::from_utf8_lossy(refused_path)
                );
            }
        }
    }

    /// #3834 P0-1: `OpenSink::Native` passes the serving carrier's
    /// `GuestCpuCount` (`OpenContext::guest_cpus`) to `ProcVfs::open`, so a
    /// non-default carrier CPU topology renders identical `/proc/cpuinfo` and
    /// `/proc/stat` for native callers and `OpenSink::Task` callers alike.
    #[test]
    fn native_open_proc_cpu_topology_matches_carrier_guest_cpus() {
        let default_cpus = crate::kernel::scheduler::default_guest_cpu_count();
        let non_default = if default_cpus == 3 { 5 } else { 3 };
        assert_ne!(non_default, default_cpus);

        for native_x86 in [false, true] {
            let mut fixture = writable_fixture(Upper::Memory);
            fixture.dispatcher.proc.lock().native_x86_64 = native_x86;
            fixture
                .dispatcher
                .kernel_binding
                .read()
                .kernel()
                .publish_guest_cpu_count(non_default);
            let authority = authority_of(&fixture.dispatcher);
            let files = fixture
                .dispatcher
                .capture_one_task_context()
                .unwrap()
                .resources()
                .files();

            let read_native = |fixture: &Fixture, path: &[u8]| -> Vec<u8> {
                let fd = fixture.venue_open(&authority, path, carrick_abi::LINUX_O_RDONLY, 0);
                let name = String::from_utf8_lossy(path);
                assert!(fd >= 0, "native_x86={native_x86} open {name} failed: {fd}");
                let (read, bytes) = fixture.result(
                    None,
                    record(
                        fixture.table,
                        HostFileOp::Read,
                        fd as i32,
                        [0; 4],
                        &[],
                        16384,
                    ),
                );
                assert_eq!(read as usize, bytes.len(), "{name}: read length");
                bytes
            };

            let read_host_task = |dispatcher: &mut SyscallDispatcher, path_nul: &[u8]| -> Vec<u8> {
                let fd = root_openat(dispatcher, path_nul, carrick_abi::LINUX_O_RDONLY);
                let name = String::from_utf8_lossy(&path_nul[..path_nul.len() - 1]);
                assert!(fd >= 0, "host open {name} failed: {fd}");
                let description = files
                    .slot(FileSlotNumber::for_open_fd(fd as i32).unwrap())
                    .unwrap()
                    .description();
                let mut host_bytes = Vec::new();
                assert_eq!(
                    description.inspect_kind(|open| {
                        if let super::super::fd_table::OpenDescription::SyntheticFile {
                            contents,
                            ..
                        } = open
                        {
                            host_bytes = contents.clone();
                            true
                        } else {
                            false
                        }
                    }),
                    Some(true),
                    "{name}: expected SyntheticFile description"
                );
                host_bytes
            };

            let native_cpuinfo = read_native(&fixture, b"/proc/cpuinfo");
            let task_cpuinfo = read_host_task(&mut fixture.dispatcher, b"/proc/cpuinfo\0");
            assert_eq!(
                native_cpuinfo, task_cpuinfo,
                "native_x86={native_x86} /proc/cpuinfo must match OpenSink::Task for non-default GuestCpuCount={non_default}"
            );
            let cpuinfo_text = String::from_utf8_lossy(&native_cpuinfo);
            let processor_count = cpuinfo_text
                .lines()
                .filter(|line| line.starts_with("processor\t:"))
                .count();
            assert_eq!(
                processor_count, non_default,
                "native_x86={native_x86} /proc/cpuinfo must report {non_default} processors (not default {default_cpus}): {cpuinfo_text}"
            );

            let native_stat = read_native(&fixture, b"/proc/stat");
            let task_stat = read_host_task(&mut fixture.dispatcher, b"/proc/stat\0");
            assert_eq!(
                native_stat, task_stat,
                "native_x86={native_x86} /proc/stat must match OpenSink::Task for non-default GuestCpuCount={non_default}"
            );
            let stat_text = String::from_utf8_lossy(&native_stat);
            let per_cpu_lines = stat_text
                .lines()
                .filter(|line| {
                    line.strip_prefix("cpu")
                        .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
                })
                .count();
            assert_eq!(
                per_cpu_lines, non_default,
                "native_x86={native_x86} /proc/stat must report {non_default} cpuN lines (not default {default_cpus}): {stat_text}"
            );
        }
    }

    /// Two live processes: the root, opening through its host task and host
    /// fd table, and a native fork child whose descriptors live in its own
    /// ring table. Each opens through its own path. The child's descriptor
    /// lands only in its ring table: nothing is reserved or installed in
    /// the root's host table, whose numbering stays the root's alone, and
    /// closing the child's descriptor releases its description without
    /// touching the root's.
    #[test]
    fn native_open_lands_only_in_the_callers_ring_table() {
        let lower = rootfs();
        let mut root = SyscallDispatcher::with_rootfs(
            carrick_vfs::rootfs::RootFs::from_immutable_host_dir(lower.path()).unwrap(),
        );
        // The child's own ring table (a fork child's table is its own copy).
        let child = SyscallDispatcher::new();
        let owner = Arc::new(HostIpc::new(1 << 20).unwrap());
        let child_files = child
            .capture_one_task_context()
            .unwrap()
            .resources()
            .files();
        let map = map();
        child_files.publish_ipc(Arc::clone(&owner), map).unwrap();
        let raw = map.lookup(child_files.id().raw()).unwrap();
        let table = fd::TableId::from_raw(fd::RawTableId {
            authority: raw.authority,
            index: raw.index,
            generation: raw.generation,
        });
        let authority = authority_of(&root);
        let root_files = root.capture_one_task_context().unwrap().resources().files();
        let root_slots = |files: &Arc<crate::kernel::FileTable>| {
            (0..8)
                .map(|fd| {
                    files
                        .slot(FileSlotNumber::for_open_fd(fd).unwrap())
                        .is_some()
                })
                .collect::<Vec<_>>()
        };
        let before = root_slots(&root_files);

        let mut open = record(
            [raw.authority, raw.index, raw.generation],
            HostFileOp::Openat,
            FDCWD,
            [CREATE, 0o644, 0, 0],
            b"/tmp/child",
            0,
        );
        authority.stamp(&mut open);
        root.serve_native_host_file_in(&owner, &mut open, None)
            .unwrap();
        let native = host_file::reply(&open).unwrap().result as i32;
        assert_eq!(native, 3, "the child's lowest free ring descriptor");
        let region = owner.region();
        let ring = region.fd(crate::el1_zone::HostLockWait);
        assert_eq!(ring.getfd(table, fd::Fd(native)), Ok(false));
        assert_eq!(
            root_slots(&root_files),
            before,
            "nothing installed in the root's host table"
        );

        // The root's next open still gets its own lowest free descriptor:
        // nothing was reserved there either.
        assert_eq!(root_openat(&mut root, b"/tmp/root\0", CREATE), 3);
        let description = owner
            .with_pinned_host_resource(table, fd::Fd(native), |resource| {
                resource
                    .downcast_ref::<NativeOpenFile>()
                    .map(|file| Arc::clone(&file.description))
            })
            .unwrap()
            .expect("a venue-opened description");
        assert_eq!(
            description.fd_ref_count(),
            1,
            "the ring descriptor's reference"
        );
        let root_description = root_files
            .slot(FileSlotNumber::for_open_fd(3).unwrap())
            .unwrap();
        assert!(
            !Arc::ptr_eq(&root_description.description(), &description),
            "two descriptions, one per process"
        );

        // Closing the child's descriptor releases its description only.
        let retained = owner.retained_host_resources();
        let released = ring.close(table, fd::Fd(native)).unwrap().unwrap();
        owner.release(released.backing).unwrap();
        assert_eq!(owner.retained_host_resources(), retained - 1);
        assert_eq!(description.fd_ref_count(), 0, "release_fd_ref ran");
        assert_eq!(root_description.description().fd_ref_count(), 1);
        assert_eq!(
            root_openat(&mut root, b"/tmp/root2\0", CREATE),
            4,
            "the child's close freed nothing in the root's table"
        );
    }

    /// #1392: a native caller's path resolves under its own cwd, carried
    /// by value, whatever the host task's live cwd or credentials are now.
    /// Two callers of one tree with separate cwds create files side by side,
    /// and the host task's later chdir changes neither.
    #[test]
    fn native_paths_resolve_under_each_callers_own_cwd() {
        let fixture = rootfs_fixture();
        let created = |authority: &CallerAccess, path: &[u8]| {
            fixture.venue_open(authority, path, CREATE, 0o644)
        };
        let base = authority_of(&fixture.dispatcher);
        let tmp = base.in_cwd("/tmp");
        let etc = base.in_cwd("/usr");
        // The host task moves after the children were "forked".
        fixture.dispatcher.set_cwd("/etc");
        assert!(created(&tmp, b"made-in-tmp") >= 0);
        assert!(created(&etc, b"made-in-usr") >= 0);
        let root = authority_of(&fixture.dispatcher).in_cwd("/");
        assert!(
            fixture.venue_open(&root, b"/tmp/made-in-tmp", carrick_abi::LINUX_O_RDONLY, 0) >= 0
        );
        assert!(
            fixture.venue_open(&root, b"/usr/made-in-usr", carrick_abi::LINUX_O_RDONLY, 0) >= 0
        );
        assert_eq!(
            fixture.venue_open(&root, b"/etc/made-in-tmp", carrick_abi::LINUX_O_RDONLY, 0),
            carrick_abi::LINUX_ENOENT.guest_retval(),
            "the host task's cwd was never the base"
        );

        // A path record without its caller's access context is refused.
        let mut bare = record(fixture.table, HostFileOp::Openat, FDCWD, [0; 4], b"/tmp", 0);
        assert_eq!(fixture.serve(None, &mut bare), Err(NativeHostFileRefusal));
    }

    /// #1392: a caller's installed group list, even an empty one
    /// (`setgroups(0, NULL)`), is its complete set; only a caller that never
    /// ran `setgroups` gets the launch identity's `/etc/group` groups.
    #[test]
    fn native_access_keeps_an_installed_empty_group_list() {
        let fixture = rootfs_fixture();
        let authority = |groups: Option<&[u32]>| {
            let mut bytes = Vec::new();
            AccessContext::encode_into(
                &mut bytes,
                carrick_core_abi::host_file::AccessIds {
                    ruid: 1000,
                    euid: 1000,
                    suid: 1000,
                    fsuid: 1000,
                    rgid: 1000,
                    egid: 1000,
                    sgid: 1000,
                    fsgid: 1000,
                },
                0o022,
                groups,
                b"/",
                None,
            )
            .unwrap();
            let (context, _) = AccessContext::decode(&bytes).unwrap();
            fixture
                .dispatcher
                .native_access_authority(&context)
                .unwrap()
                .credentials
        };
        assert_eq!(
            authority(Some(&[])).supplementary_groups_override(),
            Some(&[][..])
        );
        assert_eq!(
            authority(Some(&[7])).supplementary_groups_override(),
            Some(&[carrick_abi::NsGid::new(7)][..])
        );
        assert_eq!(authority(None).supplementary_groups_override(), None);
        assert_eq!(authority(None).fsuid, carrick_abi::NsUid::new(1000));
    }

    /// Review #1409 (3): `O_NOATIME` is the owner's or `CAP_FOWNER`'s, which
    /// the carrier models from the fsuid (`dac_identity`), never the euid.
    /// A split identity tells them apart.
    #[test]
    fn native_noatime_open_is_keyed_on_the_fsuid() {
        // A host upper reports the file's real owner (the test's host uid).
        let fixture = writable_fixture(Upper::Host);
        let root = authority_of(&fixture.dispatcher).in_cwd("/");
        assert!(fixture.venue_open(&root, b"/tmp/noatime", CREATE, 0o644) >= 0);
        let split = |euid: u32, fsuid: u32| {
            let mut access = root.clone();
            access.credentials = Arc::new(crate::kernel::Credentials::from_values(
                crate::kernel::CredentialsValues {
                    id: fixture
                        .dispatcher
                        .kernel_binding
                        .read()
                        .kernel()
                        .object_ids()
                        .credentials_id()
                        .unwrap(),
                    ruid: carrick_abi::NsUid::new(euid),
                    euid: carrick_abi::NsUid::new(euid),
                    suid: carrick_abi::NsUid::new(euid),
                    rgid: carrick_abi::NsGid::ROOT,
                    egid: carrick_abi::NsGid::ROOT,
                    sgid: carrick_abi::NsGid::ROOT,
                    fsuid: carrick_abi::NsUid::new(fsuid),
                    fsgid: carrick_abi::NsGid::ROOT,
                    umask: 0o022,
                },
            ));
            fixture.venue_open(
                &access,
                b"/tmp/noatime",
                carrick_abi::LINUX_O_RDONLY | LinuxOpenFlags::NOATIME.bits(),
                0,
            )
        };
        assert_eq!(
            split(0, 4321),
            carrick_abi::LINUX_EPERM.guest_retval(),
            "a non-owner fsuid has no CAP_FOWNER, whatever the euid"
        );
        assert!(split(4321, 0) >= 0, "fsuid 0 holds CAP_FOWNER");
    }

    /// #1392: the chdir lookup (a `Newfstatat` with a name area) answers the
    /// directory's canonical spelling, ENOTDIR for a file and ENOENT for a
    /// missing name.
    #[test]
    fn native_chdir_lookup_names_the_canonical_directory() {
        let fixture = rootfs_fixture();
        let base = authority_of(&fixture.dispatcher).in_cwd("/usr");
        let lookup = |authority: &CallerAccess, path: &[u8]| {
            fixture.result(
                Some(authority),
                record(
                    fixture.table,
                    HostFileOp::Newfstatat,
                    FDCWD,
                    [0; 4],
                    path,
                    carrick_personality_linux::native_host_file::LINUX_STAT_BYTES + 4096,
                ),
            )
        };
        let (result, output) = lookup(&base, b"../tmp/./");
        assert_eq!(result, 0);
        let name = &output[carrick_personality_linux::native_host_file::LINUX_STAT_BYTES..];
        assert_eq!(name, b"/tmp");
        assert!(fixture.venue_open(&base, b"/tmp/plain", CREATE, 0o644) >= 0);
        assert_eq!(
            lookup(&base, b"/tmp/plain").0,
            carrick_abi::LINUX_ENOTDIR.guest_retval()
        );
        assert_eq!(
            lookup(&base, b"/nonexistent").0,
            carrick_abi::LINUX_ENOENT.guest_retval()
        );
    }

    fn published_private_source(
        fixture: &mut Fixture,
        path: &str,
    ) -> Arc<dyn carrick_hal::fork_stock::HostBackingRetention> {
        let context = fixture.dispatcher.capture_one_task_context().unwrap();
        let mut memory =
            super::super::outcome::LinearMemory::new(0x4000, [path.as_bytes(), &[0]].concat());
        let opened = fixture
            .dispatcher
            .dispatch(
                &context,
                super::super::SyscallRequest::new(
                    56,
                    crate::compat::SyscallArgs::from([(-100_i64) as u64, 0x4000, 0, 0, 0, 0]),
                ),
                &mut memory,
                &crate::compat::CompatReporter::default(),
            )
            .unwrap();
        let DispatchOutcome::Returned { value: number } = opened else {
            panic!("host open: {opened:?}");
        };
        let slot = context
            .resources()
            .files()
            .slot(FileSlotNumber::for_open_fd(number as i32).unwrap())
            .unwrap();
        let original = Arc::downgrade(&slot.description());
        drop(slot);
        let mut map = record(
            fixture.table,
            HostFileOp::MapPrivate,
            number as i32,
            [0; 4],
            &[],
            carrick_core_abi::host_file::MapSourceObjectReply::BYTES,
        );
        let source = fixture
            .dispatcher
            .serve_native_host_file_in(&fixture.owner, &mut map, None)
            .unwrap()
            .retained_source
            .expect("published physical source");
        let closed = fixture
            .dispatcher
            .dispatch(
                &context,
                super::super::SyscallRequest::new(
                    57,
                    crate::compat::SyscallArgs::from([number as u64, 0, 0, 0, 0, 0]),
                ),
                &mut memory,
                &crate::compat::CompatReporter::default(),
            )
            .unwrap();
        assert!(matches!(closed, DispatchOutcome::Returned { value: 0 }));
        assert!(
            original.upgrade().is_none(),
            "mapping does not own the publication description"
        );
        source
    }

    #[test]
    fn published_private_map_source_survives_host_close_without_a_publication_cycle() {
        use carrick_hal::fork_stock::HostBackingRead;
        let source = published_private_source(&mut rootfs_fixture(), "/lib/libc.so.6");
        let bytes = source
            .read(HostBackingRead::new(source.identity(), 4096).unwrap())
            .unwrap();
        assert_eq!(&bytes[..15], b"\x7fELF-libc-bytes");
        assert!(bytes[15..].iter().all(|byte| *byte == 0));
    }

    /// `HostFileOp::MapShared` (#1338) retains a source only for a host file
    /// the carrier can map, opened read-write, and that source lends the
    /// file's host fd. A read-only description is EACCES (mmap(2)); a file
    /// with no host fd (the rootfs overlay) is refused, so it stays a counted ENOSYS rather than a
    /// private snapshot.
    #[test]
    fn native_shared_map_serves_only_a_read_write_host_file() {
        let _window_guard = carrick_vfs::host_size::test_resize_hook::lock_window_tests();
        use std::os::unix::fs::MetadataExt;
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("window");
        std::fs::write(&path, vec![0x5a; 5000]).unwrap();
        let mut dispatcher = SyscallDispatcher::default();
        dispatcher.set_fs_backend(Box::new(
            carrick_vfs::fs_backend::HostFsBackend::from_path(std::path::Path::new("/")).unwrap(),
        ));
        let mut fixture = fixture_with(dispatcher, None);
        let context = fixture.dispatcher.capture_one_task_context().unwrap();
        let open = |fixture: &mut Fixture, flags: u64| {
            let mut memory = super::super::outcome::LinearMemory::new(
                0x4000,
                [path.to_str().unwrap().as_bytes(), &[0]].concat(),
            );
            let opened = fixture
                .dispatcher
                .dispatch(
                    &context,
                    super::super::SyscallRequest::new(
                        56,
                        crate::compat::SyscallArgs::from([
                            (-100_i64) as u64,
                            0x4000,
                            flags,
                            0,
                            0,
                            0,
                        ]),
                    ),
                    &mut memory,
                    &crate::compat::CompatReporter::default(),
                )
                .unwrap();
            let DispatchOutcome::Returned { value } = opened else {
                panic!("host open: {opened:?}");
            };
            value as i32
        };
        let read_write = open(&mut fixture, carrick_abi::LINUX_O_RDWR as u64);
        let read_only = open(&mut fixture, carrick_abi::LINUX_O_RDONLY as u64);
        let shared = |fd: i32| {
            let mut map = record(
                fixture.table,
                HostFileOp::MapShared,
                fd,
                [0, 8192, 0, 0],
                &[],
                carrick_core_abi::host_file::MapSourceObjectReply::BYTES,
            );
            let served =
                fixture
                    .dispatcher
                    .serve_native_host_file_in(&fixture.owner, &mut map, None);
            (served, map)
        };
        // A host file the root opened (inherited by the child as a physical
        // hold): the window's source lends the same host inode.
        let (served, map) = shared(read_write);
        let source = served
            .unwrap()
            .retained_source
            .expect("a window retains its source");
        let reply = host_file::reply(&map).unwrap();
        assert_eq!(reply.result, 0);
        let named =
            carrick_core_abi::host_file::MapSourceObjectReply::decode(reply.output).unwrap();
        assert_eq!(
            (named.source.handle, named.source.generation),
            (source.identity().handle(), source.identity().generation())
        );
        let lent = std::fs::File::from(source.host_file().expect("a host file to map"))
            .metadata()
            .unwrap();
        let real = std::fs::metadata(&path).unwrap();
        assert_eq!((lent.dev(), lent.ino()), (real.dev(), real.ino()));
        assert_eq!(
            named.object.map(|id| (id.device(), id.inode().get())),
            Some((real.dev(), real.ino()))
        );
        assert_eq!(lent.len(), 5000);

        let (served, map) = shared(read_only);
        assert!(served.unwrap().retained_source.is_none());
        assert_eq!(
            host_file::reply(&map).unwrap().result,
            carrick_abi::LINUX_EACCES.guest_retval()
        );

        let fixture = rootfs_fixture();
        let authority = authority_of(&fixture.dispatcher);
        let mut open = record(
            fixture.table,
            HostFileOp::Openat,
            FDCWD,
            [carrick_abi::LINUX_O_RDWR as u64, 0, 0, 0],
            b"/lib/libc.so.6",
            0,
        );
        fixture.serve(Some(&authority), &mut open).unwrap();
        let fd = host_file::reply(&open).unwrap().result as i32;
        assert!(fd >= 0, "rootfs open: {fd}");
        let mut map = record(
            fixture.table,
            HostFileOp::MapShared,
            fd,
            [0, 4096, 0, 0],
            &[],
            carrick_core_abi::host_file::MapSourceObjectReply::BYTES,
        );
        assert!(
            fixture
                .dispatcher
                .serve_native_host_file_in(&fixture.owner, &mut map, None)
                .is_err(),
            "an overlay file has no host pages to share"
        );
    }

    /// `MAP_SHARED|MAP_ANONYMOUS` (#3176): a `MapShared` record flagged
    /// [`host_file::MAP_SHARED_ANONYMOUS`] names no descriptor. Each one
    /// retains a fresh, zero-filled host object of the page-rounded length
    /// as a window source. The flag binds only `fd == -1` at offset 0: a
    /// record naming a descriptor, or an offset, is refused with no source,
    /// and a zero length is EINVAL.
    #[test]
    fn native_shared_anonymous_map_retains_a_fresh_object_only_without_a_descriptor() {
        let _window_guard = carrick_vfs::host_size::test_resize_hook::lock_window_tests();
        use std::io::Read;
        use std::os::unix::fs::MetadataExt;
        let fixture = fixture_with(SyscallDispatcher::default(), None);
        let anonymous = |fd: i32, offset: u64, length: u64| {
            let mut bytes = vec![
                0u8;
                host_file::record_len(0, host_file::MapSourceObjectReply::BYTES)
                    .unwrap()
            ];
            host_file::encode(
                &mut bytes,
                HostFileHeader {
                    op: HostFileOp::MapShared,
                    table: fixture.table,
                    fd,
                    flags: host_file::MAP_SHARED_ANONYMOUS,
                    args: [offset, length, 0, 0],
                },
                &[],
                host_file::MapSourceObjectReply::BYTES,
            )
            .unwrap();
            let served =
                fixture
                    .dispatcher
                    .serve_native_host_file_in(&fixture.owner, &mut bytes, None);
            (served, bytes)
        };
        let lent = |served: Result<NativeHostFileServed, NativeHostFileRefusal>| {
            let source = served.unwrap().retained_source.expect("a window source");
            std::fs::File::from(source.host_file().expect("a host object to map"))
        };
        let (served, map) = anonymous(-1, 0, 5000);
        assert_eq!(host_file::reply(&map).unwrap().result, 0);
        let mut first = lent(served);
        let (served, _) = anonymous(-1, 0, 4096);
        let second = lent(served);
        let (a, b) = (first.metadata().unwrap(), second.metadata().unwrap());
        assert_eq!((a.len(), b.len()), (8192, 4096), "page-rounded objects");
        assert_ne!(
            (a.dev(), a.ino()),
            (b.dev(), b.ino()),
            "one object per mapping"
        );
        let mut bytes = Vec::new();
        first.read_to_end(&mut bytes).unwrap();
        assert!(bytes.len() == 8192 && bytes.iter().all(|byte| *byte == 0));

        // Bad inputs: a descriptor or an offset is refused, with no source.
        for (fd, offset) in [(3, 0), (-1, 4096), (0, 0)] {
            let (served, map) = anonymous(fd, offset, 4096);
            assert!(served.is_err(), "fd {fd} offset {offset} must be refused");
            assert!(host_file::reply(&map).is_none(), "no reply was written");
        }
        let (served, map) = anonymous(-1, 0, 0);
        assert!(served.unwrap().retained_source.is_none());
        assert_eq!(
            host_file::reply(&map).unwrap().result,
            carrick_abi::LINUX_EINVAL.guest_retval()
        );
    }

    #[test]
    fn published_private_source_rechecks_eof_after_truncation() {
        use carrick_hal::fork_stock::HostBackingRead;
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("source");
        std::fs::write(&path, vec![0x41; 4097]).unwrap();
        let mut dispatcher = SyscallDispatcher::default();
        dispatcher.set_fs_backend(Box::new(
            carrick_vfs::fs_backend::HostFsBackend::from_path(std::path::Path::new("/")).unwrap(),
        ));
        let mut fixture = fixture_with(dispatcher, None);
        let source = published_private_source(&mut fixture, path.to_str().unwrap());
        let second_page =
            HostBackingRead::new(source.identity().advance(4096).unwrap(), 4096).unwrap();
        let bytes = source.read(second_page).unwrap();
        assert_eq!(bytes[0], 0x41);
        assert!(bytes[1..].iter().all(|byte| *byte == 0));
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(4096)
            .unwrap();
        assert_eq!(
            source.read(second_page),
            Err(carrick_hal::fork_stock::HostBackingReadError::Inaccessible),
            "no supply past the new EOF"
        );
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(0)
            .unwrap();
        assert_eq!(
            source.read(HostBackingRead::new(source.identity(), 4096).unwrap()),
            Err(carrick_hal::fork_stock::HostBackingReadError::Inaccessible),
        );
    }

    #[test]
    fn native_private_map_source_reads_the_opened_file() {
        use carrick_hal::fork_stock::HostBackingRead;
        let fixture = rootfs_fixture();
        let authority = authority_of(&fixture.dispatcher);
        let mut open = record(
            fixture.table,
            HostFileOp::Openat,
            FDCWD,
            [0; 4],
            b"/lib/libc.so.6",
            0,
        );
        fixture.serve(Some(&authority), &mut open).unwrap();
        let fd = host_file::reply(&open).unwrap().result as i32;
        let mut map = record(
            fixture.table,
            HostFileOp::MapPrivate,
            fd,
            [0; 4],
            &[],
            carrick_core_abi::host_file::MapSourceObjectReply::BYTES,
        );
        let served = fixture
            .dispatcher
            .serve_native_host_file_in(&fixture.owner, &mut map, None)
            .unwrap();
        let source = served
            .retained_source
            .expect("a mapping retains its source");
        let reply = host_file::reply(&map).unwrap();
        assert_eq!(reply.result, 0);
        let named =
            carrick_core_abi::host_file::MapSourceObjectReply::decode(reply.output).unwrap();
        let identity = source.identity();
        assert_eq!(
            (named.source.handle, named.source.generation),
            (identity.handle(), identity.generation())
        );
        let meta = source
            .host_file_metadata()
            .expect("host-backed rootfs fixture exposes fstat identity");
        assert_eq!(
            named.object,
            carrick_core_abi::HostFileObjectIdentity::from_raw(meta.device, meta.inode),
            "host-backed file reply must carry the descriptor's (st_dev, st_ino)"
        );
        let bytes = source
            .read(HostBackingRead::new(identity.advance(4).unwrap(), 4096).unwrap())
            .unwrap();
        // The file's bytes at offset 4, then the zero tail of the last page
        // within EOF's page (Linux zero-fills a partial final page).
        assert_eq!(&bytes[..11], b"-libc-bytes", "file bytes at offset 4");
        assert!(bytes[11..].iter().all(|byte| *byte == 0), "zero page tail");

        // A second mapping of the same description gets its own source, so
        // retiring one mapping's source never drops the other's.
        let mut again = record(
            fixture.table,
            HostFileOp::MapPrivate,
            fd,
            [0; 4],
            &[],
            carrick_core_abi::host_file::MapSourceObjectReply::BYTES,
        );
        let second = fixture
            .dispatcher
            .serve_native_host_file_in(&fixture.owner, &mut again, None)
            .unwrap()
            .retained_source
            .expect("a second mapping retains a source");
        assert_ne!(
            second.identity().handle(),
            identity.handle(),
            "each private mapping owns an exclusive source"
        );

        // A directory has no mmap operation; stdio is not a mapping source.
        let mut dir = record(
            fixture.table,
            HostFileOp::Openat,
            FDCWD,
            [carrick_abi::LINUX_O_DIRECTORY, 0, 0, 0],
            b"/usr",
            0,
        );
        fixture.serve(Some(&authority), &mut dir).unwrap();
        let dir = host_file::reply(&dir).unwrap().result as i32;
        let map_dir = record(
            fixture.table,
            HostFileOp::MapPrivate,
            dir,
            [0; 4],
            &[],
            carrick_core_abi::host_file::MapSourceObjectReply::BYTES,
        );
        assert_eq!(
            fixture.result(None, map_dir).0,
            carrick_abi::LINUX_ENODEV.guest_retval()
        );
        let mut map_stdio = record(
            fixture.table,
            HostFileOp::MapPrivate,
            1,
            [0; 4],
            &[],
            carrick_core_abi::host_file::MapSourceObjectReply::BYTES,
        );
        assert_eq!(
            fixture.serve(None, &mut map_stdio),
            Err(NativeHostFileRefusal)
        );
    }

    #[test]
    /// Venue control only: supplied custody clones/references are not process births.
    fn native_readlink_uses_live_mm_executable_custody() {
        use carrick_hal::fork_stock::ForkHostBackingCustody;
        use carrick_vfs::fs_backend::{FsBackend as _, MemoryBackend};
        let backend = MemoryBackend::new();
        for path in ["/first", "/second"] {
            backend.set_file_contents(path, b"image".to_vec()).unwrap();
            backend.set_mode(path, 0o755).unwrap();
        }
        let mut dispatcher = SyscallDispatcher::new();
        dispatcher.set_fs_backend(Box::new(backend));
        let mut fixture =
            fixture_with_owner(dispatcher, None, |context| context.kernel().ipc().unwrap());
        let context = fixture.dispatcher.capture_one_task_context().unwrap();
        let acquire = |path| {
            fixture.dispatcher.retain_native_executable(
                fixture
                    .dispatcher
                    .acquire_exec_source(&context, path)
                    .unwrap(),
            )
        };
        let mut first = ForkHostBackingCustody::default();
        first.bind_executable(acquire("/first"));
        let fork = first.clone();
        let shared_mm = &first;
        let mut successor = ForkHostBackingCustody::default();
        successor.bind_executable(acquire("/second"));
        let readlink =
            |fixture: &Fixture, custody: &ForkHostBackingCustody, path: &[u8], capacity| {
                let mut bytes = record(
                    fixture.table,
                    HostFileOp::Readlinkat,
                    FDCWD,
                    [0; 4],
                    path,
                    capacity,
                );
                authority_of(&fixture.dispatcher).stamp(&mut bytes);
                fixture
                    .dispatcher
                    .serve_native_host_file(&mut bytes, custody.executable())
                    .unwrap();
                let reply = host_file::reply(&bytes).unwrap();
                (reply.result, reply.output.to_vec())
            };
        assert_eq!(
            readlink(&fixture, shared_mm, b"/proc/self/exe", 128),
            (6, b"/first".to_vec())
        );
        assert_eq!(
            readlink(&fixture, &fork, b"/proc/self/exe", 128),
            (6, b"/first".to_vec())
        );
        assert_eq!(
            readlink(&fixture, &successor, b"/proc/self/exe", 128),
            (7, b"/second".to_vec())
        );
        assert_eq!(
            readlink(&fixture, &successor, b"/proc/self/exe", 3),
            (3, b"/se".to_vec())
        );
        assert!(
            fixture
                .dispatcher
                .acquire_exec_source(&context, "/missing")
                .is_err()
        );
        assert_eq!(
            readlink(&fixture, &first, b"/proc/self/exe", 128).1,
            b"/first"
        );

        // Root mutations traverse production dispatch and notify the same registry.
        let mutate = |fixture: &mut Fixture, nr, paths: &[u8], args| {
            let mut memory = super::super::outcome::LinearMemory::new(0x4000, paths.to_vec());
            let result = fixture
                .dispatcher
                .dispatch(
                    &context,
                    super::super::SyscallRequest::new(nr, crate::compat::SyscallArgs::from(args)),
                    &mut memory,
                    &crate::compat::CompatReporter::default(),
                )
                .unwrap();
            assert!(
                matches!(result, DispatchOutcome::Returned { value: 0 }),
                "{result:?}"
            );
        };
        mutate(
            &mut fixture,
            38,
            b"/first\0/moved\0",
            [FDCWD as u64, 0x4000, FDCWD as u64, 0x4007, 0, 0],
        );
        for custody in [&first, &fork] {
            assert_eq!(
                readlink(&fixture, custody, b"/proc/self/exe", 128).1,
                b"/moved"
            );
        }
        mutate(
            &mut fixture,
            35,
            b"/moved\0",
            [FDCWD as u64, 0x4000, 0, 0, 0, 0],
        );
        for custody in [&first, &fork] {
            assert_eq!(
                readlink(&fixture, custody, b"/proc/self/exe", 128).1,
                b"/moved (deleted)"
            );
        }
        assert_eq!(
            readlink(&fixture, &successor, b"/proc/self/exe", 128).1,
            b"/second"
        );
        let held = first.executable().unwrap();
        let weak = Arc::downgrade(&held);
        drop(held);
        drop(first);
        assert!(weak.upgrade().is_some());
        drop(fork);
        assert!(
            weak.upgrade().is_none(),
            "MM retirement releases its executable"
        );
        let held = successor.executable().unwrap();
        let weak = Arc::downgrade(&held);
        drop(held);
        drop(successor);
        assert!(
            weak.upgrade().is_none(),
            "cancel drops unadopted successor custody"
        );
    }

    #[test]
    fn native_readlink_serves_ordinary_links_and_refuses_foreign_magic() {
        let lower = rootfs();
        let rootfs = carrick_vfs::rootfs::RootFs::from_immutable_host_dir(lower.path()).unwrap();
        let fixture = fixture_with_owner(
            SyscallDispatcher::with_rootfs(rootfs),
            Some(lower),
            |context| context.kernel().ipc().unwrap(),
        );
        let authority = authority_of(&fixture.dispatcher);
        let serve = |authority: &CallerAccess, bytes: &mut Vec<u8>| {
            authority.stamp(bytes);
            fixture
                .dispatcher
                .serve_native_host_file(bytes, None)
                .map(|_| ())
        };
        let mut ordinary = record(
            fixture.table,
            HostFileOp::Readlinkat,
            FDCWD,
            [0; 4],
            b"/lib",
            128,
        );
        serve(&authority, &mut ordinary).unwrap();
        let reply = host_file::reply(&ordinary).unwrap();
        assert_eq!((reply.result, reply.output), (7, b"usr/lib".as_slice()));
        for path in [
            b"/proc/7/exe".as_slice(),
            b"/proc/self/cwd",
            b"/dev/fd/1",
            b"/proc/self/exe",
        ] {
            let mut bytes = record(
                fixture.table,
                HostFileOp::Readlinkat,
                FDCWD,
                [0; 4],
                path,
                128,
            );
            assert_eq!(serve(&authority, &mut bytes), Err(NativeHostFileRefusal));
        }
        let mut confined = authority.clone();
        confined.root = Some("/usr".into());
        let mut bytes = record(
            fixture.table,
            HostFileOp::Readlinkat,
            FDCWD,
            [0; 4],
            b"/lib",
            128,
        );
        assert_eq!(serve(&confined, &mut bytes), Err(NativeHostFileRefusal));
    }

    fn dirent_names(records: &[u8]) -> Vec<String> {
        let mut names = Vec::new();
        let mut at = 0;
        while at + 19 <= records.len() {
            let reclen = u16::from_le_bytes([records[at + 16], records[at + 17]]) as usize;
            let name = &records[at + 19..at + reclen];
            let end = name.iter().position(|b| *b == 0).unwrap_or(name.len());
            names.push(String::from_utf8_lossy(&name[..end]).into_owned());
            at += reclen;
        }
        names
    }

    /// #4118 P0 (Bug A, `last_sibling_raw_exit`): when a host leader on a
    /// ring-stocked lifecycle page raw-exits beside a live ring-owned sibling,
    /// the surviving sibling's `HostFile` crossing (`write(1)`) still resolves
    /// `HostRootResources::snapshot()` through the exact live task and its
    /// retained dead leader. Non-ring-stocked tasks, mismatched leader
    /// generations, and exited tasks are refused.
    #[test]
    fn host_root_resources_survives_retired_leader_only_for_live_ring_stocked_task() {
        use carrick_el1_abi::Lifecycle as _;

        let lower = rootfs();
        let rootfs = carrick_vfs::rootfs::RootFs::from_immutable_host_dir(lower.path()).unwrap();
        let fixture = fixture_with_owner(
            SyscallDispatcher::with_rootfs(rootfs),
            Some(lower),
            |context| context.kernel().ipc().unwrap(),
        );
        let root = fixture.dispatcher.capture_one_task_context().unwrap();
        let kernel = Arc::clone(root.kernel());
        let resources = super::super::resources::HostRootResources::capture(&root);

        let thread_plan = crate::kernel::ClonePlan::from_flags(
            carrick_abi::LinuxCloneFlags::THREAD
                | carrick_abi::LinuxCloneFlags::SIGHAND
                | carrick_abi::LinuxCloneFlags::VM,
        )
        .expect("thread plan");

        // Clone and retire one host sibling so the task has a populated
        let page = root.thread().control_lease().lifecycle();
        // SAFETY: test exercises the ring-stocked branch of surviving host-root resources.
        let _owner = page
            .begin_ring_stock_admission(unsafe {
                carrick_el1_abi::RingStockOwnerProof::new_for_installed_owner()
            })
            .expect("fresh root page has no committed owner")
            .expect("fresh root page admits ring stock")
            .commit();

        // Capture a non-leader sibling's HostRootResources before retiring it
        // (its clone on a ring-stocked page never host-stocks the page).
        let host_sibling = kernel
            .clone_thread(
                &root,
                thread_plan,
                carrick_hal::ThreadId::synthetic_for_tests(41_181),
                None,
            )
            .unwrap();
        let stale_sibling_resources =
            super::super::resources::HostRootResources::capture(&host_sibling);
        kernel.exit_thread(&host_sibling, None).unwrap();
        // Record one live ring birth on the lifecycle page so the host leader's
        // raw exit retires only the leader thread and keeps the task live.
        page.thread_born()
            .expect("ring birth must increment live count");
        assert_eq!(page.live(), 2, "leader + ring birth are live");

        // Leader retires via non-last raw exit; task remains live for the ring member.
        kernel.exit_thread(&root, None).unwrap();
        assert!(!root.exact_thread_is_live());
        assert!(kernel.task_is_live(root.task().key().id));

        // Production entry: surviving ring member writes "S\n" to fd 1 through
        // `serve_host_root_file(&resources, ...)`.
        let mut write_rec = record(fixture.table, HostFileOp::Write, 1, [0; 4], b"S\n", 0);
        fixture
            .dispatcher
            .serve_host_root_file(&resources, &mut write_rec, None)
            .unwrap_or_else(|err| {
                panic!("ring member write(1) must succeed past host leader raw exit: {err:?}")
            });
        assert_eq!(host_file::reply(&write_rec).unwrap().result, 2);
        assert_eq!(fixture.dispatcher.stdout(), b"S\n");

        // Negative 1: a different retired thread's key (not the task's dead_leader)
        // must be refused.
        let mut wrong_leader = record(fixture.table, HostFileOp::Write, 1, [0; 4], b"X\n", 0);
        assert!(
            matches!(
                fixture.dispatcher.serve_host_root_file(
                    &stale_sibling_resources,
                    &mut wrong_leader,
                    None
                ),
                Err(NativeHostFileRefusal)
            ),
            "a non-leader retired thread key must not reuse dead_leader resources"
        );
        assert_eq!(fixture.dispatcher.stdout(), b"S\n");

        // Negative 2: a non-ring-stocked task whose leader retires beside a
        // host sibling must refuse `HostRootResources::snapshot()`.
        let (other_kernel, other_root) =
            crate::kernel::continuation::test_support::bootstrap(41_182);
        let other_sibling = other_kernel
            .clone_thread(
                &other_root,
                thread_plan,
                carrick_hal::ThreadId::synthetic_for_tests(41_183),
                None,
            )
            .unwrap();
        let other_resources = super::super::resources::HostRootResources::capture(&other_root);
        assert!(
            !other_root
                .thread()
                .control_lease()
                .lifecycle()
                .ring_stocked()
        );
        other_kernel.exit_thread(&other_root, None).unwrap();
        assert!(
            other_resources.snapshot().is_err(),
            "non-ring-stocked dead leader must be refused"
        );
        drop(other_sibling);

        // Negative 3: once the task itself exits, `serve_host_root_file` refuses.
        kernel
            .exit_task(
                root.task().key().id,
                crate::kernel::LinuxWaitStatus::exited(79),
                None,
            )
            .unwrap();
        let mut after_exit = record(fixture.table, HostFileOp::Write, 1, [0; 4], b"Z\n", 0);
        assert!(
            matches!(
                fixture
                    .dispatcher
                    .serve_host_root_file(&resources, &mut after_exit, None),
                Err(NativeHostFileRefusal)
            ),
            "exited task must refuse HostRootResources"
        );
    }

    /// #4118 P0 (Bug B, `terminal_owner_sigkill` & `terminal_owner_non_object`):
    /// a ring-owned member reading implicit host stdin (`fd 0`) does not get
    /// `-ENOSYS` and never blocks a carrier thread: when empty and blocking, it
    /// enrolls on the shared `HostReadinessReactor` and returns `host_ready_wait`;
    /// with `O_NONBLOCK` it answers `-EAGAIN`; without a waiter it refuses;
    /// when bytes arrive the reactor notifies its queue and the rerun returns
    /// the bytes; on EOF it returns 0 immediately.
    #[test]
    fn native_implicit_stdin_read_waits_on_host_readiness_then_reads_and_eof() {
        use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};

        struct LocalCarrierZone {
            zone: carrick_test_support::ZeroedBox<
                carrick_sched_core::ZoneTables<carrick_sched_core::ParkedContextWords>,
            >,
        }
        impl carrick_sched_core::CarrierZoneWake<carrick_sched_core::ParkedContextWords>
            for LocalCarrierZone
        {
            fn zone(
                &self,
            ) -> &carrick_sched_core::ZoneTables<carrick_sched_core::ParkedContextWords>
            {
                &self.zone
            }
            fn resched(&self, _slot: carrick_el1_abi::SlotId) {}
            fn take_undelivered(&self) -> Option<carrick_sched_core::WakeUndelivered> {
                None
            }
        }

        let lower = rootfs();
        let rootfs = carrick_vfs::rootfs::RootFs::from_immutable_host_dir(lower.path()).unwrap();
        let fixture = fixture_with_owner(
            SyscallDispatcher::with_rootfs(rootfs),
            Some(lower),
            |context| context.kernel().ipc().unwrap(),
        );
        let root = fixture.dispatcher.capture_one_task_context().unwrap();
        let kernel = Arc::clone(root.kernel());
        let resources = super::super::resources::HostRootResources::capture(&root);

        let wait_service = crate::kernel::continuation::CarrierWaitService::new(Arc::new(
            crate::kernel::Scheduler::new(Arc::clone(&kernel)),
        ));
        wait_service.serve_host_readiness();

        // SAFETY: the shared zone ABI's empty state is all-zero; test-only allocation.
        let zone = unsafe {
            carrick_test_support::ZeroedBox::<
                carrick_sched_core::ZoneTables<carrick_sched_core::ParkedContextWords>,
            >::new_zeroed()
        };
        let carrier_zone = Arc::new(LocalCarrierZone { zone });
        let waiter_id = carrier_zone
            .zone
            .alloc_record(carrick_sched_core::ThreadIdentity {
                mm: root.shared().mm().id().raw(),
                tid: 41_189,
                serial: 2,
                generation: 2,
                file_table: 0,
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity: 1,
                lifecycle_page: 0,
                control_slot: 0,
            })
            .expect("allocate waiter record");
        let waiter = carrick_el1_abi::RecordRef {
            id: waiter_id,
            incarnation: carrier_zone.zone.record(waiter_id).incarnation(),
        };
        assert!(fixture.owner.bind_carrier_zone(carrier_zone).is_ok());

        let mut fds = [0i32; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let (pipe_read, pipe_write) =
            unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
        fixture
            .dispatcher
            .fs_view()
            .set_stdin_host_fd_for_test(pipe_read);

        // Negative: empty blocking read with no authenticated waiter refuses
        // rather than blocking a carrier thread.
        let mut no_waiter = record(fixture.table, HostFileOp::Read, 0, [0; 4], &[], 16);
        assert!(
            matches!(
                fixture
                    .dispatcher
                    .serve_host_root_file(&resources, &mut no_waiter, None),
                Err(NativeHostFileRefusal)
            ),
            "blocking stdin read without waiter must refuse instead of blocking"
        );

        // Blocking read on empty pipe enrolls on HostReadinessReactor and returns
        // host_ready_wait without blocking.
        let mut wait_rec = record(fixture.table, HostFileOp::Read, 0, [0; 4], &[], 16);
        let served = fixture
            .dispatcher
            .serve_host_root_file(&resources, &mut wait_rec, Some(waiter))
            .unwrap_or_else(|err| {
                panic!("blocking stdin read with waiter must arm host_ready_wait: {err:?}")
            });
        let initial_rev = served
            .host_ready_wait
            .expect("empty stdin pipe must return host_ready_wait");
        assert!(host_file::reply(&wait_rec).is_none());
        assert_eq!(kernel.host_readiness().enrolled(), 1);

        // O_NONBLOCK read on empty pipe answers -EAGAIN immediately and cancels prior wait.
        let [authority, index, generation] = fixture.table;
        let table = fd::TableId::from_raw(fd::RawTableId {
            authority,
            index,
            generation,
        });
        fixture
            .owner
            .set_host_nonblock(table, fd::Fd(0), true)
            .unwrap();
        let mut nonblock_rec = record(fixture.table, HostFileOp::Read, 0, [0; 4], &[], 16);
        let nonblock_served = fixture
            .dispatcher
            .serve_host_root_file(&resources, &mut nonblock_rec, Some(waiter))
            .unwrap_or_else(|err| {
                panic!("O_NONBLOCK stdin read must succeed with -EAGAIN: {err:?}")
            });
        assert!(nonblock_served.host_ready_wait.is_none());
        assert_eq!(
            host_file::reply(&nonblock_rec).unwrap().result,
            carrick_abi::LINUX_EAGAIN.guest_retval()
        );
        fixture
            .owner
            .set_host_nonblock(table, fd::Fd(0), false)
            .unwrap();

        // Re-arm blocking wait, then write one byte to the pipe and observe the
        // reactor notifying the member's host-readiness queue.
        let mut armed_rec = record(fixture.table, HostFileOp::Read, 0, [0; 4], &[], 16);
        let armed = fixture
            .dispatcher
            .serve_host_root_file(&resources, &mut armed_rec, Some(waiter))
            .unwrap_or_else(|err| panic!("re-arm blocking stdin read: {err:?}"));
        let armed_rev = armed.host_ready_wait.unwrap();
        assert_eq!(armed_rev, initial_rev);
        assert_eq!(kernel.host_readiness().enrolled(), 1);

        assert_eq!(
            unsafe { libc::write(pipe_write.as_raw_fd(), b"R".as_ptr().cast(), 1) },
            1
        );
        // The reactor takes the enrolment under its lock, then notifies the
        // member outside it. Observe the revision used by the member's park.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut observed = fixture.owner.host_ready_revision(waiter);
        while observed.is_none_or(|revision| revision == armed_rev)
            && std::time::Instant::now() < deadline
        {
            std::thread::sleep(std::time::Duration::from_millis(1));
            observed = fixture.owner.host_ready_revision(waiter);
        }
        assert_eq!(
            kernel.host_readiness().enrolled(),
            0,
            "HostReadinessReactor must fire when stdin pipe becomes readable"
        );
        assert_ne!(
            observed.expect("member's host-readiness queue must remain bound"),
            armed_rev,
            "reactor firing must advance member's host-readiness queue revision"
        );

        // Rerun returns the byte immediately.
        let mut ready_rec = record(fixture.table, HostFileOp::Read, 0, [0; 4], &[], 16);
        let ready = fixture
            .dispatcher
            .serve_host_root_file(&resources, &mut ready_rec, Some(waiter))
            .unwrap_or_else(|err| panic!("ready stdin read: {err:?}"));
        assert!(ready.host_ready_wait.is_none());
        let reply = host_file::reply(&ready_rec).unwrap();
        assert_eq!((reply.result, reply.output), (1, b"R".as_slice()));

        // Zero-length read returns 0 immediately even on an empty pipe.
        let mut zero_rec = record(fixture.table, HostFileOp::Read, 0, [0; 4], &[], 0);
        let zero = fixture
            .dispatcher
            .serve_host_root_file(&resources, &mut zero_rec, Some(waiter))
            .unwrap_or_else(|err| panic!("zero-length stdin read: {err:?}"));
        assert!(zero.host_ready_wait.is_none());
        assert_eq!(host_file::reply(&zero_rec).unwrap().result, 0);

        // EOF (writer closed) returns 0 immediately without waiting.
        drop(pipe_write);
        let mut eof_rec = record(fixture.table, HostFileOp::Read, 0, [0; 4], &[], 16);
        let eof = fixture
            .dispatcher
            .serve_host_root_file(&resources, &mut eof_rec, Some(waiter))
            .unwrap_or_else(|err| panic!("EOF stdin read: {err:?}"));
        assert!(eof.host_ready_wait.is_none());
        let eof_reply = host_file::reply(&eof_rec).unwrap();
        assert_eq!((eof_reply.result, eof_reply.output), (0, b"".as_slice()));
    }

    #[test]
    fn native_open_proc_stat_matches_task_path_for_same_thread() {
        use carrick_sched_core::{
            AffinitySource, CarrierZoneWake, ParkedContextWords, ParkedSnapshotBusy,
            ThreadIdentity, ZoneCredentials, ZoneNamespaceIds, ZoneTables,
        };
        use std::collections::HashMap;
        use std::num::NonZeroU32;

        struct SingleZone {
            zone: carrick_test_support::ZeroedBox<ZoneTables<ParkedContextWords>>,
            visible: HashMap<(u64, u64), ZoneNamespaceIds>,
        }
        impl CarrierZoneWake<ParkedContextWords> for SingleZone {
            fn zone(&self) -> &ZoneTables<ParkedContextWords> {
                &self.zone
            }
            fn resched(&self, _slot: carrick_el1_abi::SlotId) {}
            fn take_undelivered(&self) -> Option<carrick_sched_core::WakeUndelivered> {
                None
            }
            fn record_namespace_ids(
                &self,
                control_slot: u64,
                lifecycle_page: u64,
            ) -> Result<Option<ZoneNamespaceIds>, ParkedSnapshotBusy> {
                Ok(self.visible.get(&(control_slot, lifecycle_page)).copied())
            }
        }

        let lower = rootfs();
        let rootfs = carrick_vfs::rootfs::RootFs::from_immutable_host_dir(lower.path()).unwrap();
        let mut fixture = fixture_with_owner(
            SyscallDispatcher::with_rootfs(rootfs),
            Some(lower),
            |context| context.kernel().ipc().unwrap(),
        );
        let root = fixture.dispatcher.capture_one_task_context().unwrap();
        let pid = crate::namespace::pid::ns_visible_task_pid(root.task()).unwrap_or(1);
        let tid = crate::namespace::pid::ns_visible_thread_tid(root.thread()).unwrap_or(pid);
        let resources = super::super::resources::HostRootResources::capture(&root);
        let files = root.resources().files();
        let namespace = root
            .task()
            .pid_ns_region()
            .and_then(|region| region.visible_domain())
            .unwrap_or_else(carrick_el1_abi::VisibleNamespace::unmapped);
        // SAFETY: zero is the valid empty state of ZoneTables.
        let zone = unsafe {
            carrick_test_support::ZeroedBox::<ZoneTables<ParkedContextWords>>::new_zeroed()
        };
        let root_id = zone
            .alloc_record(ThreadIdentity {
                tid: u64::try_from(root.thread().key().tid.raw()).unwrap(),
                serial: root.thread().key().serial.raw(),
                mm: root.shared().mm().id().raw(),
                file_table: 0,
                generation: 1,
                affinity_source: AffinitySource::UNBOUND,
                affinity: 1,
                lifecycle_page: 0x2010,
                control_slot: 0x1010,
            })
            .expect("root zone record");
        let root_wait_key = carrick_sched_core::object_wait::ObjectWaitKey::new(1, 1).expect("key");
        zone.bind_object_wait(
            root_wait_key,
            &carrick_sched_core::ShortLockSpin,
            &|owned| {
                let _ = owned.into_parts();
            },
        )
        .expect("bind root");
        let root_guard = zone
            .object_wait(
                root_wait_key,
                &carrick_sched_core::ShortLockSpin,
                &|owned| {
                    let _ = owned.into_parts();
                },
            )
            .expect("lock root");
        root_guard
            .park(
                root_guard.snapshot(),
                root_id,
                carrick_sched_core::object_wait::OperationToken::new(1, 2).expect("token"),
            )
            .expect("park root");
        let mut root_effects = carrick_sched_core::WakeEffects::default();
        root_guard
            .notify_object(carrick_el1_abi::SlotId::new(0), &mut root_effects)
            .expect("notify root");
        drop(root_guard);
        let root_ref = zone.record_ref(root_id);
        let mut visible = HashMap::new();
        visible.insert(
            (0x1010, 0x2010),
            ZoneNamespaceIds {
                namespace,
                member: NonZeroU32::new(tid).unwrap(),
                group: NonZeroU32::new(pid),
                credentials: Some(ZoneCredentials {
                    ruid: 0,
                    euid: 0,
                    suid: 0,
                    fsuid: 0,
                    rgid: 0,
                    egid: 0,
                    sgid: 0,
                    fsgid: 0,
                    dumpable: 1,
                    cap_flags: 0,
                }),
            },
        );
        assert!(
            fixture
                .owner
                .bind_carrier_zone(Arc::new(SingleZone { zone, visible }))
                .is_ok()
        );

        let read_native = |fixture: &Fixture, path: &[u8]| -> Vec<u8> {
            let mut open_rec = record(
                fixture.table,
                HostFileOp::Openat,
                FDCWD,
                [carrick_abi::LINUX_O_RDONLY, 0, 0, 0],
                path,
                0,
            );
            fixture
                .dispatcher
                .serve_host_root_file(&resources, &mut open_rec, Some(root_ref))
                .expect("serve openat");
            let fd = host_file::reply(&open_rec).expect("open reply").result;
            let name = String::from_utf8_lossy(path);
            assert!(fd >= 0, "native open {name} failed: {fd}");
            let mut read_rec = record(
                fixture.table,
                HostFileOp::Read,
                fd as i32,
                [0; 4],
                &[],
                4096,
            );
            fixture
                .dispatcher
                .serve_host_root_file(&resources, &mut read_rec, Some(root_ref))
                .expect("serve read");
            let reply = host_file::reply(&read_rec).expect("read reply");
            assert_eq!(
                reply.result as usize,
                reply.output.len(),
                "{name}: read length"
            );
            reply.output.to_vec()
        };
        let read_task = |dispatcher: &mut SyscallDispatcher, path_nul: &[u8]| -> Vec<u8> {
            let fd = root_openat(dispatcher, path_nul, carrick_abi::LINUX_O_RDONLY);
            let name = String::from_utf8_lossy(&path_nul[..path_nul.len() - 1]);
            assert!(fd >= 0, "task open {name} failed: {fd}");
            let description = files
                .slot(FileSlotNumber::for_open_fd(fd as i32).unwrap())
                .unwrap()
                .description();
            let mut contents = Vec::new();
            assert_eq!(
                description.inspect_kind(|open| {
                    if let super::super::fd_table::OpenDescription::SyntheticFile {
                        contents: bytes,
                        ..
                    } = open
                    {
                        contents = bytes.clone();
                        true
                    } else {
                        false
                    }
                }),
                Some(true),
                "{name}: expected SyntheticFile"
            );
            contents
        };

        for path in [
            format!("/proc/{pid}/stat"),
            format!("/proc/{pid}/task/{tid}/stat"),
        ] {
            let mut path_nul = path.as_bytes().to_vec();
            path_nul.push(0);
            let native_bytes = read_native(&fixture, path.as_bytes());
            let task_bytes = read_task(&mut fixture.dispatcher, &path_nul);
            let native_str = String::from_utf8(native_bytes).expect("utf-8 native stat");
            let task_str = String::from_utf8(task_bytes).expect("utf-8 task stat");
            let (native_head, native_tail) = native_str.rsplit_once(") ").expect("native comm");
            let (task_head, task_tail) = task_str.rsplit_once(") ").expect("task comm");
            assert_eq!(
                native_head, task_head,
                "{path} header must match identically between OpenSink::Native and OpenSink::Task"
            );
            let native_fields: Vec<&str> = native_tail.trim_end().split(' ').collect();
            let task_fields: Vec<&str> = task_tail.trim_end().split(' ').collect();
            assert_eq!(native_fields.len(), task_fields.len(), "{path} field count");
            for (idx, (n, t)) in native_fields.iter().zip(task_fields.iter()).enumerate() {
                // Fields 14 (utime) and 15 (stime) are indices 11 and 12 after ") "
                // and may advance monotonically between the two reads.
                if idx == 11 || idx == 12 {
                    let n_val: u64 = n.parse().expect("native cpu tick");
                    let t_val: u64 = t.parse().expect("task cpu tick");
                    assert!(
                        t_val >= n_val,
                        "{path} field {} regressed: {n} -> {t}",
                        idx + 3
                    );
                } else {
                    assert_eq!(
                        n,
                        t,
                        "{path} field {} mismatch: native={native_str:?} task={task_str:?}",
                        idx + 3
                    );
                }
            }
        }
    }

    #[test]
    fn native_open_proc_syscall_distinguishes_two_live_mms_and_retires_gone_pid() {
        use carrick_sched_core::object_wait::{ObjectWaitKey, OperationToken};
        use carrick_sched_core::{
            AffinitySource, CarrierZoneWake, ParkedContextWords, ParkedSnapshotBusy, ShortLockSpin,
            ThreadIdentity, ZoneCredentials, ZoneNamespaceIds, ZoneTables,
        };
        use std::collections::HashMap;
        use std::num::NonZeroU32;

        struct MappedCarrierZone {
            zone: carrick_test_support::ZeroedBox<ZoneTables<ParkedContextWords>>,
            visible: HashMap<(u64, u64), ZoneNamespaceIds>,
        }
        impl CarrierZoneWake<ParkedContextWords> for MappedCarrierZone {
            fn zone(&self) -> &ZoneTables<ParkedContextWords> {
                &self.zone
            }
            fn resched(&self, _slot: carrick_el1_abi::SlotId) {}
            fn take_undelivered(&self) -> Option<carrick_sched_core::WakeUndelivered> {
                None
            }
            fn record_namespace_ids(
                &self,
                control_slot: u64,
                lifecycle_page: u64,
            ) -> Result<Option<ZoneNamespaceIds>, ParkedSnapshotBusy> {
                Ok(self.visible.get(&(control_slot, lifecycle_page)).copied())
            }
        }

        let lower = rootfs();
        let rootfs = carrick_vfs::rootfs::RootFs::from_immutable_host_dir(lower.path()).unwrap();
        let fixture = fixture_with_owner(
            SyscallDispatcher::with_rootfs(rootfs),
            Some(lower),
            |context| context.kernel().ipc().unwrap(),
        );
        let root = fixture.dispatcher.capture_one_task_context().unwrap();
        let resources = super::super::resources::HostRootResources::capture(&root);

        // SAFETY: zero is the valid empty state of ZoneTables.
        let zone = unsafe {
            carrick_test_support::ZeroedBox::<ZoneTables<ParkedContextWords>>::new_zeroed()
        };
        let mut visible = HashMap::new();
        let make_id = |mm: u64, tid: u64, serial: u64, ctl: u64, page: u64| ThreadIdentity {
            tid,
            serial,
            mm,
            file_table: 0,
            generation: 1,
            affinity_source: AffinitySource::UNBOUND,
            affinity: 1,
            lifecycle_page: page,
            control_slot: ctl,
        };
        let root_creds = ZoneCredentials {
            ruid: 0,
            euid: 0,
            suid: 0,
            fsuid: 0,
            rgid: 0,
            egid: 0,
            sgid: 0,
            fsgid: 0,
            dumpable: 1,
            cap_flags: 0,
        };
        let ns = carrick_el1_abi::VisibleNamespace::unmapped();
        let vis = |id: u32| ZoneNamespaceIds {
            namespace: ns,
            member: NonZeroU32::new(id).unwrap(),
            group: NonZeroU32::new(id),
            credentials: Some(root_creds),
        };

        // Process A (MM 101, visible pid/tid 10): parked in futex.
        let a_uaddr = 0x4c_4b70u64;
        let a_id = zone
            .alloc_record(make_id(101, 1001, 11, 0x1010, 0x2010))
            .expect("record A");
        visible.insert((0x1010, 0x2010), vis(10));
        let a_bucket = ZoneTables::bucket_of(101, a_uaddr);
        let a_guard = zone.lock(a_bucket, &ShortLockSpin).expect("bucket A");
        // SAFETY: exclusively owned unpublished record before park publication.
        unsafe {
            let ctx = zone.record(a_id).ctx_mut();
            let mut words = ParkedContextWords::ZERO;
            words.frame[..15]
                .copy_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 202, 0, 0, 0x80, a_uaddr]);
            words.frame[15] = 0x42_1229;
            words.frame[18] = 0x7f64_4438_7228;
            *ctx = words;
        }
        let a_seq = zone.next_seq(a_id);
        zone.enqueue(&a_guard, a_id, a_seq, 101, a_uaddr, u32::MAX, 0)
            .expect("enqueue A");
        zone.publish_park(a_id, a_seq);
        drop(a_guard);

        // Process B (MM 202, visible pid/tid 20): parked in object wait (read).
        let b_key = ObjectWaitKey::new(9, 1).expect("object key");
        zone.bind_object_wait(b_key, &ShortLockSpin, &|owned| {
            let _ = owned.into_parts();
        })
        .expect("bind B");
        let b_guard = zone
            .object_wait(b_key, &ShortLockSpin, &|owned| {
                let _ = owned.into_parts();
            })
            .expect("object wait B");
        let b_id = zone
            .alloc_record(make_id(202, 2002, 22, 0x1020, 0x2020))
            .expect("record B");
        visible.insert((0x1020, 0x2020), vis(20));
        // SAFETY: exclusively owned unpublished record before park publication.
        unsafe {
            let ctx = zone.record(b_id).ctx_mut();
            let mut words = ParkedContextWords::ZERO;
            words.frame[..15].copy_from_slice(&[
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                1,
                0x7f64_43b8_624f,
                3,
            ]);
            words.frame[15] = 0x44_327e;
            words.frame[18] = 0x7f64_43b8_61d8;
            *ctx = words;
        }
        let b_token = OperationToken::new(1, 2).expect("token");
        b_guard
            .park(b_guard.snapshot(), b_id, b_token)
            .expect("park B");
        drop(b_guard);

        // Process C (MM 303, visible pid/tid 30): running (queued) reader.
        let c_key = ObjectWaitKey::new(10, 1).expect("object key C");
        zone.bind_object_wait(c_key, &ShortLockSpin, &|owned| {
            let _ = owned.into_parts();
        })
        .expect("bind C");
        let c_guard = zone
            .object_wait(c_key, &ShortLockSpin, &|owned| {
                let _ = owned.into_parts();
            })
            .expect("object wait C");
        let c_id = zone
            .alloc_record(make_id(303, 3003, 33, 0x1030, 0x2030))
            .expect("record C");
        visible.insert((0x1030, 0x2030), vis(30));
        let c_token = OperationToken::new(2, 2).expect("token C");
        c_guard
            .park(c_guard.snapshot(), c_id, c_token)
            .expect("park C");
        let mut c_effects = carrick_sched_core::WakeEffects::default();
        c_guard
            .notify_object(carrick_el1_abi::SlotId::new(0), &mut c_effects)
            .expect("notify C to Queued/Running");
        drop(c_guard);
        let c_ref = zone.record_ref(c_id);

        // Process D (MM 404, visible pid/tid 40): unprivileged uid/gid 1000, running.
        let d_key = ObjectWaitKey::new(12, 1).expect("object key D");
        zone.bind_object_wait(d_key, &ShortLockSpin, &|owned| {
            let _ = owned.into_parts();
        })
        .expect("bind D");
        let d_guard = zone
            .object_wait(d_key, &ShortLockSpin, &|owned| {
                let _ = owned.into_parts();
            })
            .expect("object wait D");
        let d_id = zone
            .alloc_record(make_id(404, 4004, 44, 0x1040, 0x2040))
            .expect("record D");
        d_guard
            .park(
                d_guard.snapshot(),
                d_id,
                OperationToken::new(3, 2).expect("token D"),
            )
            .expect("park D");
        let mut d_effects = carrick_sched_core::WakeEffects::default();
        d_guard
            .notify_object(carrick_el1_abi::SlotId::new(0), &mut d_effects)
            .expect("notify D to Queued/Running");
        drop(d_guard);
        visible.insert(
            (0x1040, 0x2040),
            ZoneNamespaceIds {
                namespace: ns,
                member: NonZeroU32::new(40).unwrap(),
                group: NonZeroU32::new(40),
                credentials: Some(ZoneCredentials {
                    ruid: 1000,
                    euid: 1000,
                    suid: 1000,
                    fsuid: 1000,
                    rgid: 1000,
                    egid: 1000,
                    sgid: 1000,
                    fsgid: 1000,
                    dumpable: 1,
                    cap_flags: 0,
                }),
            },
        );
        let d_ref = zone.record_ref(d_id);

        let carrier = Arc::new(MappedCarrierZone { zone, visible });
        let carrier_handle = Arc::clone(&carrier);
        assert!(fixture.owner.bind_carrier_zone(carrier).is_ok());

        let open_as_c = |path: &[u8]| -> Result<Vec<u8>, i64> {
            let mut open_rec = record(
                fixture.table,
                HostFileOp::Openat,
                FDCWD,
                [carrick_abi::LINUX_O_RDONLY, 0, 0, 0],
                path,
                0,
            );
            fixture
                .dispatcher
                .serve_host_root_file(&resources, &mut open_rec, Some(c_ref))
                .expect("serve openat");
            let fd = host_file::reply(&open_rec).expect("open reply").result;
            if fd < 0 {
                return Err(fd);
            }
            let mut read_rec = record(fixture.table, HostFileOp::Read, fd as i32, [0; 4], &[], 256);
            fixture
                .dispatcher
                .serve_host_root_file(&resources, &mut read_rec, Some(c_ref))
                .expect("serve read");
            let reply = host_file::reply(&read_rec).expect("read reply");
            assert_eq!(reply.result as usize, reply.output.len());
            Ok(reply.output.to_vec())
        };

        assert_eq!(
            open_as_c(b"/proc/10/task/10/syscall"),
            Ok(b"202 0x4c4b70 0x80 0x0 0x0 0x0 0x0 0x7f6444387228 0x421229\n".to_vec())
        );
        assert_eq!(
            open_as_c(b"/proc/20/task/20/syscall"),
            Ok(b"0 0x3 0x7f6443b8624f 0x1 0x0 0x0 0x0 0x7f6443b861d8 0x44327e\n".to_vec())
        );
        assert_eq!(open_as_c(b"/proc/30/syscall"), Ok(b"running\n".to_vec()));
        assert_eq!(open_as_c(b"/proc/self/syscall"), Ok(b"running\n".to_vec()));
        assert_eq!(
            open_as_c(b"/proc/thread-self/syscall"),
            Ok(b"running\n".to_vec())
        );
        assert_eq!(
            open_as_c(b"/proc/10/task/20/syscall"),
            Err(carrick_abi::LINUX_ENOENT.guest_retval()),
            "cross-MM /proc/<pidA>/task/<tidB>/syscall must be ENOENT"
        );
        // Non-root caller D (1000:1000) cannot open root-owned /proc/10/task/10/syscall,
        // and statx reports 0400 owned by 0:0.
        let mut d_open = record(
            fixture.table,
            HostFileOp::Openat,
            FDCWD,
            [carrick_abi::LINUX_O_RDONLY, 0, 0, 0],
            b"/proc/10/task/10/syscall",
            0,
        );
        fixture
            .dispatcher
            .serve_host_root_file(&resources, &mut d_open, Some(d_ref))
            .expect("serve non-root openat");
        assert_eq!(
            host_file::reply(&d_open).expect("non-root reply").result,
            carrick_abi::LINUX_EACCES.guest_retval(),
            "non-root /proc/<root>/syscall must fail with EACCES"
        );
        let mut statx_rec = record(
            fixture.table,
            HostFileOp::Statx,
            FDCWD,
            [0xfff, 0, 0, 0],
            b"/proc/10/task/10/syscall",
            std::mem::size_of::<carrick_abi::LinuxStatx>(),
        );
        fixture
            .dispatcher
            .serve_host_root_file(&resources, &mut statx_rec, Some(d_ref))
            .expect("serve statx");
        let statx_reply = host_file::reply(&statx_rec).expect("statx reply");
        assert_eq!(statx_reply.result, 0);
        let stx_mode = u16::from_le_bytes(statx_reply.output[0x1c..0x1e].try_into().unwrap());
        let stx_uid = u32::from_le_bytes(statx_reply.output[0x14..0x18].try_into().unwrap());
        let stx_gid = u32::from_le_bytes(statx_reply.output[0x18..0x1c].try_into().unwrap());
        assert_eq!(
            (stx_mode & 0o7777, stx_uid, stx_gid),
            (0o400, 0, 0),
            "statx must report mode 0400 owned by target euid:egid"
        );
        assert_eq!(
            open_as_c(b"/proc/999/syscall"),
            Err(carrick_abi::LINUX_ENOENT.guest_retval())
        );
        let a_stat = String::from_utf8(open_as_c(b"/proc/10/task/10/stat").unwrap()).unwrap();
        assert!(
            a_stat.contains(") S "),
            "expected sleeping state, got {a_stat:?}"
        );

        // Retire Process B: consume its object-wait token via switch_in_full,
        // free the record, and verify a gone PID returns ENOENT, never stale bytes.
        let b_slot = carrick_el1_abi::SlotId::new(1);
        let b_exec_slot = carrick_sched_core::ExecutionSlot::zone(b_slot);
        carrier_handle
            .zone
            .drive(b_slot, 2, &carrick_sched_core::OwedPasses::new());
        carrier_handle.zone.publish_slot(
            b_slot,
            202,
            None,
            0,
            &carrick_sched_core::OwedPasses::new(),
        );
        carrier_handle.zone.occupancy.vacate_any(b_exec_slot);
        assert!(carrier_handle.zone.occupancy.replace(b_exec_slot, 0, 202));
        let b_guard = carrier_handle
            .zone
            .object_wait(b_key, &ShortLockSpin, &|owned| {
                let _ = owned.into_parts();
            })
            .expect("object wait B for retire");
        let mut effects = carrick_sched_core::WakeEffects::default();
        b_guard
            .notify_object(b_slot, &mut effects)
            .expect("notify B");
        drop(b_guard);
        carrier_handle.zone.enter_guest(b_slot);
        let switched = carrier_handle
            .zone
            .switch_in_full(b_slot, &carrick_sched_core::OwedPasses::new())
            .expect("switch in B to consume token");
        assert_eq!(switched.record(), b_id);
        // SAFETY: `switch_in_full` gave `b_slot` exclusive ownership of `b_id`
        // after `notify_object` unlinked its registration.
        let _consumed = unsafe { carrier_handle.zone.record(b_id).take_object_operation() };
        carrier_handle.zone.free_record(b_id);
        assert_eq!(
            carrier_handle.zone.record(b_id).claim(),
            carrick_el1_abi::Claim::Free,
            "record B must actually be freed"
        );
        assert_eq!(
            open_as_c(b"/proc/20/task/20/syscall"),
            Err(carrick_abi::LINUX_ENOENT.guest_retval()),
            "retired process B must return ENOENT"
        );
        assert_eq!(
            open_as_c(b"/proc/20/task/20/stat"),
            Err(carrick_abi::LINUX_ENOENT.guest_retval())
        );
    }

    #[test]
    fn serial_host_task_open_proc_syscall_and_stat_reads_arm_zone_workers() {
        use carrick_el1_abi::record_el1_region_host_ptr;
        use carrick_sched_core::object_wait::{ObjectWaitKey, OperationToken};
        use carrick_sched_core::{
            AffinitySource, ParkedSnapshotBusy, ShortLockSpin, ThreadIdentity, ZoneCredentials,
            ZoneNamespaceIds, ZoneNamespaceSource,
        };
        use std::collections::HashMap;
        use std::num::NonZeroU32;

        struct MapNamespaceSource(HashMap<(u64, u64), ZoneNamespaceIds>);
        impl ZoneNamespaceSource for MapNamespaceSource {
            fn record_namespace_ids(
                &self,
                control_slot: u64,
                lifecycle_page: u64,
            ) -> Result<Option<ZoneNamespaceIds>, ParkedSnapshotBusy> {
                Ok(self.0.get(&(control_slot, lifecycle_page)).copied())
            }
        }

        struct RestoreRegion(usize);
        impl Drop for RestoreRegion {
            fn drop(&mut self) {
                record_el1_region_host_ptr(self.0);
            }
        }

        let mut region = carrick_test_support::TestEl1Region::zeroed();
        let _restore = RestoreRegion(carrick_el1_abi::get_el1_region_host_ptr());
        record_el1_region_host_ptr(region.as_mut_ptr() as usize);
        let zone = carrick_el1_abi::zone_tables().expect("test EL1 region exposes ZoneTables");

        let mut fixture = writable_fixture(Upper::Memory);
        let root = fixture.dispatcher.capture_one_task_context().unwrap();
        let root_pid = crate::namespace::pid::ns_visible_task_pid(root.task()).unwrap_or(1);
        let root_tid_raw = u64::try_from(root.thread().key().tid.raw()).unwrap();
        let root_serial = root.thread().key().serial.raw();
        let files = root.resources().files();

        let mut visible = HashMap::new();
        let make_id = |mm: u64, tid: u64, serial: u64, ctl: u64, page: u64| ThreadIdentity {
            tid,
            serial,
            mm,
            file_table: 0,
            generation: 1,
            affinity_source: AffinitySource::UNBOUND,
            affinity: 1,
            lifecycle_page: page,
            control_slot: ctl,
        };
        let root_ns = root
            .task()
            .pid_ns_region()
            .and_then(|region| region.visible_domain())
            .unwrap_or_else(carrick_el1_abi::VisibleNamespace::unmapped);
        let root_creds = ZoneCredentials {
            ruid: 0,
            euid: 0,
            suid: 0,
            fsuid: 0,
            rgid: 0,
            egid: 0,
            sgid: 0,
            fsgid: 0,
            dumpable: 1,
            cap_flags: 0,
        };
        let vis = |member: u32, group: u32| ZoneNamespaceIds {
            namespace: root_ns,
            member: NonZeroU32::new(member).unwrap(),
            group: NonZeroU32::new(group),
            credentials: Some(root_creds),
        };

        // Match production: `settle_zone_exit` -> `ZoneTables::release_current`
        // frees the host-loaded caller's home ZoneRecord at the host boundary,
        // leaving `zone_record()` pointing at a freed slot while its CLONE_THREAD
        // workers remain parked in `root_mm`.
        let root_mm = root.shared().mm().id().raw();
        let root_page = 0x2010u64;
        let root_rec = zone
            .alloc_record(make_id(
                root_mm,
                root_tid_raw,
                root_serial,
                0x1010,
                root_page,
            ))
            .expect("root record");
        visible.insert((0x1010, root_page), vis(root_pid, root_pid));
        root.thread()
            .control_slot()
            .bind_zone_record(zone.record_ref(root_rec));
        zone.free_record(root_rec);

        // Ring-born CLONE_THREAD futex worker (not in root.task().threads() or kernel.registry()).
        let ftid = root_pid + 100;
        let futex_uaddr = 0x42_0010u64;
        let futex_rec = zone
            .alloc_record(make_id(root_mm, 2001, 21, 0x1020, root_page))
            .expect("futex worker record");
        visible.insert((0x1020, root_page), vis(ftid, root_pid));
        let futex_bucket = carrick_sched_core::ZoneTables::bucket_of(root_mm, futex_uaddr);
        let futex_guard = zone
            .lock(futex_bucket, &ShortLockSpin)
            .expect("futex bucket");
        // SAFETY: exclusively owned unpublished record before park publication.
        unsafe {
            let ctx = zone.record(futex_rec).ctx_mut();
            ctx.native.x[8] = 98; // AArch64 NR_FUTEX
            ctx.native.x[0] = futex_uaddr;
            ctx.native.x[1] = 128; // FUTEX_WAIT_PRIVATE
            ctx.native.x[2] = 0;
            ctx.native.sp_el0 = 0x7f00_1000;
            ctx.native.pc = 0x40_1200;
        }
        let futex_seq = zone.next_seq(futex_rec);
        zone.enqueue(
            &futex_guard,
            futex_rec,
            futex_seq,
            root_mm,
            futex_uaddr,
            u32::MAX,
            0,
        )
        .expect("enqueue futex worker");
        zone.publish_park(futex_rec, futex_seq);
        drop(futex_guard);

        // Ring-born CLONE_THREAD pipe-read worker (not in root.task().threads() or kernel.registry()).
        let ptid = root_pid + 101;
        let pipe_key = ObjectWaitKey::new(11, 1).expect("pipe object key");
        zone.bind_object_wait(pipe_key, &ShortLockSpin, &|owned| {
            let _ = owned.into_parts();
        })
        .expect("bind pipe wait");
        let pipe_guard = zone
            .object_wait(pipe_key, &ShortLockSpin, &|owned| {
                let _ = owned.into_parts();
            })
            .expect("pipe wait guard");
        let pipe_rec = zone
            .alloc_record(make_id(root_mm, 2002, 22, 0x1030, root_page))
            .expect("pipe worker record");
        visible.insert((0x1030, root_page), vis(ptid, root_pid));
        // SAFETY: exclusively owned unpublished record before park publication.
        unsafe {
            let ctx = zone.record(pipe_rec).ctx_mut();
            ctx.native.x[8] = 63; // AArch64 NR_READ
            ctx.native.x[0] = 5;
            ctx.native.x[1] = 0x42_0020;
            ctx.native.x[2] = 1;
            ctx.native.sp_el0 = 0x7f00_2000;
            ctx.native.pc = 0x40_1300;
        }
        let pipe_token = OperationToken::new(3, 2).expect("pipe token");
        pipe_guard
            .park(pipe_guard.snapshot(), pipe_rec, pipe_token)
            .expect("park pipe worker");
        drop(pipe_guard);

        // Foreign ring-born process in a distinct MM.
        let other_pid = root_pid + 200;
        let other_mm = 602u64;
        let other_page = 0x2020u64;
        let other_uaddr = 0x43_0010u64;
        let other_rec = zone
            .alloc_record(make_id(other_mm, 3001, 31, 0x1040, other_page))
            .expect("foreign record");
        visible.insert((0x1040, other_page), vis(other_pid, other_pid));
        let other_bucket = carrick_sched_core::ZoneTables::bucket_of(other_mm, other_uaddr);
        let other_guard = zone
            .lock(other_bucket, &ShortLockSpin)
            .expect("other bucket");
        // SAFETY: exclusively owned unpublished record before park publication.
        unsafe {
            let ctx = zone.record(other_rec).ctx_mut();
            ctx.native.x[8] = 98;
            ctx.native.x[0] = other_uaddr;
            ctx.native.x[1] = 128;
            ctx.native.sp_el0 = 0x7f00_3000;
            ctx.native.pc = 0x40_1400;
        }
        let other_seq = zone.next_seq(other_rec);
        zone.enqueue(
            &other_guard,
            other_rec,
            other_seq,
            other_mm,
            other_uaddr,
            u32::MAX,
            0,
        )
        .expect("enqueue foreign");
        zone.publish_park(other_rec, other_seq);
        drop(other_guard);

        // CLONE_VM (distinct thread group) sharing `root_mm` must not appear
        // under `/proc/<root_pid>/task/<tid>` or `/proc/self/task/<tid>`.
        let clone_vm_pid = root_pid + 150;
        let clone_vm_page = 0x2030u64;
        let clone_vm_uaddr = 0x44_0010u64;
        let clone_vm_rec = zone
            .alloc_record(make_id(root_mm, 2501, 25, 0x1050, clone_vm_page))
            .expect("clone_vm record");
        visible.insert((0x1050, clone_vm_page), vis(clone_vm_pid, clone_vm_pid));
        let clone_vm_bucket = carrick_sched_core::ZoneTables::bucket_of(root_mm, clone_vm_uaddr);
        let clone_vm_guard = zone
            .lock(clone_vm_bucket, &ShortLockSpin)
            .expect("clone_vm bucket");
        // SAFETY: exclusively owned unpublished record before park publication.
        unsafe {
            let ctx = zone.record(clone_vm_rec).ctx_mut();
            ctx.native.x[8] = 98;
            ctx.native.x[0] = clone_vm_uaddr;
            ctx.native.x[1] = 128;
            ctx.native.sp_el0 = 0x7f00_4000;
            ctx.native.pc = 0x40_1500;
        }
        let clone_vm_seq = zone.next_seq(clone_vm_rec);
        zone.enqueue(
            &clone_vm_guard,
            clone_vm_rec,
            clone_vm_seq,
            root_mm,
            clone_vm_uaddr,
            u32::MAX,
            0,
        )
        .expect("enqueue clone_vm");
        zone.publish_park(clone_vm_rec, clone_vm_seq);
        drop(clone_vm_guard);

        assert!(
            root.kernel()
                .bind_zone_namespace(Arc::new(MapNamespaceSource(visible)))
                .is_ok()
        );

        let open_task = |dispatcher: &mut SyscallDispatcher, path: &str| -> Result<String, i64> {
            let mut path_nul = path.as_bytes().to_vec();
            path_nul.push(0);
            let fd = root_openat(dispatcher, &path_nul, carrick_abi::LINUX_O_RDONLY);
            if fd < 0 {
                return Err(fd);
            }
            let description = files
                .slot(FileSlotNumber::for_open_fd(fd as i32).unwrap())
                .unwrap()
                .description();
            let mut contents = Vec::new();
            assert_eq!(
                description.inspect_kind(|open| {
                    if let super::super::fd_table::OpenDescription::SyntheticFile {
                        contents: bytes,
                        ..
                    } = open
                    {
                        contents = bytes.clone();
                        true
                    } else {
                        false
                    }
                }),
                Some(true),
                "{path}: expected SyntheticFile"
            );
            Ok(String::from_utf8(contents).expect("utf-8 proc file"))
        };

        let f_stat = open_task(
            &mut fixture.dispatcher,
            &format!("/proc/{root_pid}/task/{ftid}/stat"),
        )
        .expect("futex worker stat");
        assert!(
            f_stat.contains(") S "),
            "expected sleeping stat: {f_stat:?}"
        );
        assert_eq!(
            open_task(
                &mut fixture.dispatcher,
                &format!("/proc/{root_pid}/task/{ftid}/syscall")
            ),
            Ok("98 0x420010 0x80 0x0 0x0 0x0 0x0 0x7f001000 0x401200\n".to_owned())
        );
        let p_stat = open_task(
            &mut fixture.dispatcher,
            &format!("/proc/{root_pid}/task/{ptid}/stat"),
        )
        .expect("pipe worker stat");
        assert!(
            p_stat.contains(") S "),
            "expected sleeping stat: {p_stat:?}"
        );
        assert_eq!(
            open_task(
                &mut fixture.dispatcher,
                &format!("/proc/{root_pid}/task/{ptid}/syscall")
            ),
            Ok("63 0x5 0x420020 0x1 0x0 0x0 0x0 0x7f002000 0x401300\n".to_owned())
        );
        assert_eq!(
            open_task(
                &mut fixture.dispatcher,
                &format!("/proc/self/task/{ftid}/syscall")
            ),
            Ok("98 0x420010 0x80 0x0 0x0 0x0 0x0 0x7f001000 0x401200\n".to_owned())
        );
        assert_eq!(
            open_task(
                &mut fixture.dispatcher,
                &format!("/proc/{other_pid}/syscall")
            ),
            Ok("98 0x430010 0x80 0x0 0x0 0x0 0x0 0x7f003000 0x401400\n".to_owned())
        );
        let o_stat = open_task(
            &mut fixture.dispatcher,
            &format!("/proc/{other_pid}/task/{other_pid}/stat"),
        )
        .expect("foreign stat");
        assert!(
            o_stat.contains(") S "),
            "expected sleeping stat: {o_stat:?}"
        );

        assert_eq!(
            open_task(
                &mut fixture.dispatcher,
                &format!("/proc/{clone_vm_pid}/syscall")
            ),
            Ok("98 0x440010 0x80 0x0 0x0 0x0 0x0 0x7f004000 0x401500\n".to_owned())
        );

        // Cross-MM, distinct-tgid CLONE_VM, and absent IDs must return ENOENT.
        for absent in [
            format!("/proc/{root_pid}/task/{other_pid}/stat"),
            format!("/proc/{root_pid}/task/{other_pid}/syscall"),
            format!("/proc/{root_pid}/task/{clone_vm_pid}/stat"),
            format!("/proc/{root_pid}/task/{clone_vm_pid}/syscall"),
            format!("/proc/self/task/{clone_vm_pid}/syscall"),
            format!("/proc/{root_pid}/task/{}/stat", root_pid + 999),
            format!("/proc/{root_pid}/task/{}/syscall", root_pid + 999),
        ] {
            assert_eq!(
                open_task(&mut fixture.dispatcher, &absent),
                Err(carrick_abi::LINUX_ENOENT.guest_retval()),
                "{absent} must return ENOENT"
            );
        }
    }

    #[test]
    fn native_and_task_proc_syscall_scope_to_caller_container_namespace() {
        use carrick_kernel_arena::arena::KernelArena;
        use carrick_sched_core::object_wait::{ObjectWaitKey, OperationToken};
        use carrick_sched_core::{
            AffinitySource, CarrierZoneWake, ParkedContextWords, ParkedSnapshotBusy, ShortLockSpin,
            ThreadIdentity, ZoneCredentials, ZoneNamespaceIds, ZoneTables,
        };
        use std::collections::HashMap;
        use std::num::NonZeroU32;

        struct MappedCarrierZone {
            zone: carrick_test_support::ZeroedBox<ZoneTables<ParkedContextWords>>,
            visible: HashMap<(u64, u64), ZoneNamespaceIds>,
        }
        impl CarrierZoneWake<ParkedContextWords> for MappedCarrierZone {
            fn zone(&self) -> &ZoneTables<ParkedContextWords> {
                &self.zone
            }
            fn resched(&self, _slot: carrick_el1_abi::SlotId) {}
            fn take_undelivered(&self) -> Option<carrick_sched_core::WakeUndelivered> {
                None
            }
            fn record_namespace_ids(
                &self,
                control_slot: u64,
                lifecycle_page: u64,
            ) -> Result<Option<ZoneNamespaceIds>, ParkedSnapshotBusy> {
                Ok(self.visible.get(&(control_slot, lifecycle_page)).copied())
            }
        }

        let arena = Box::leak(Box::new(KernelArena::create().expect("test kernel arena")));
        let lower = rootfs();
        let rootfs = carrick_vfs::rootfs::RootFs::from_immutable_host_dir(lower.path()).unwrap();
        let mut fixture = fixture_with_owner(
            SyscallDispatcher::with_rootfs(rootfs),
            Some(lower),
            |context| context.kernel().ipc().unwrap(),
        );
        let alpha_ctx = fixture.dispatcher.capture_one_task_context().unwrap();
        let kernel = Arc::clone(alpha_ctx.kernel());
        let alpha = alpha_ctx.container();
        if alpha.pid_region().is_none() {
            alpha
                .install_pid_ns(
                    crate::namespace::pid::NsSharedRegion::allocate(arena)
                        .expect("alpha pid namespace"),
                )
                .expect("install alpha pid namespace");
        }
        let alpha_resources = super::super::resources::HostRootResources::capture(&alpha_ctx);

        let beta = Arc::new(crate::kernel::Container::new(
            crate::kernel::LaunchContext::unmanaged(crate::kernel::RunId::new("beta-p02")),
        ));
        beta.install_pid_ns(
            crate::namespace::pid::NsSharedRegion::allocate(arena).expect("beta pid namespace"),
        )
        .expect("install beta pid namespace");
        let beta_ctx = kernel
            .prepare_container_root(
                carrick_hal::ThreadId::synthetic_for_tests(4_290),
                None,
                "beta-init".to_owned(),
                Arc::clone(&beta),
                None,
            )
            .expect("prepare beta root")
            .commit()
            .expect("commit beta root");

        let alpha_tid = u64::try_from(alpha_ctx.thread().key().tid.raw()).unwrap();
        let alpha_serial = alpha_ctx.thread().key().serial.raw();
        let alpha_mm = alpha_ctx.shared().mm().id().raw();
        let beta_tid = u64::try_from(beta_ctx.thread().key().tid.raw()).unwrap();
        let beta_serial = beta_ctx.thread().key().serial.raw();
        let beta_mm = beta_ctx.shared().mm().id().raw();
        assert_ne!(alpha_tid, beta_tid);
        assert_ne!(alpha_mm, beta_mm);

        // SAFETY: zero is the valid empty state of ZoneTables.
        let zone = unsafe {
            carrick_test_support::ZeroedBox::<ZoneTables<ParkedContextWords>>::new_zeroed()
        };
        let mut visible = HashMap::new();
        let make_id = |mm: u64, tid: u64, serial: u64, ctl: u64, page: u64| ThreadIdentity {
            tid,
            serial,
            mm,
            file_table: 0,
            generation: 1,
            affinity_source: AffinitySource::UNBOUND,
            affinity: 1,
            lifecycle_page: page,
            control_slot: ctl,
        };
        let alpha_ns = alpha
            .pid_region()
            .and_then(|region| region.visible_domain())
            .expect("alpha visible namespace domain");
        let beta_ns = beta
            .pid_region()
            .and_then(|region| region.visible_domain())
            .expect("beta visible namespace domain");
        assert_ne!(alpha_ns, beta_ns);
        let root_creds = ZoneCredentials {
            ruid: 0,
            euid: 0,
            suid: 0,
            fsuid: 0,
            rgid: 0,
            egid: 0,
            sgid: 0,
            fsgid: 0,
            dumpable: 1,
            cap_flags: 0,
        };
        let vis = |namespace: carrick_el1_abi::VisibleNamespace, id: u32| ZoneNamespaceIds {
            namespace,
            member: NonZeroU32::new(id).unwrap(),
            group: NonZeroU32::new(id),
            credentials: Some(root_creds),
        };
        let park_futex = |mm: u64,
                          tid: u64,
                          serial: u64,
                          ctl: u64,
                          page: u64,
                          syscall_nr: u64,
                          a0: u64,
                          a1: u64,
                          sp: u64,
                          pc: u64| {
            let id = zone
                .alloc_record(make_id(mm, tid, serial, ctl, page))
                .expect("alloc zone record");
            let bucket = ZoneTables::bucket_of(mm, a0);
            let guard = zone.lock(bucket, &ShortLockSpin).expect("bucket");
            // SAFETY: exclusively owned unpublished record before park publication.
            unsafe {
                let ctx = zone.record(id).ctx_mut();
                let mut words = ParkedContextWords::ZERO;
                words.frame[..15]
                    .copy_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, syscall_nr, 0, 0, a1, a0]);
                words.frame[15] = pc;
                words.frame[18] = sp;
                *ctx = words;
            }
            let seq = zone.next_seq(id);
            zone.enqueue(&guard, id, seq, mm, a0, u32::MAX, 0)
                .expect("enqueue");
            zone.publish_park(id, seq);
            drop(guard);
            zone.record_ref(id)
        };

        // Allocate Beta's init (visible pid 1) FIRST so any unscoped scan hits Beta before Alpha.
        let beta_ref = park_futex(
            beta_mm,
            beta_tid,
            beta_serial,
            0x2010,
            0x3010,
            0,
            0x2222,
            0x1,
            0x7f00_2000,
            0x40_2000,
        );
        visible.insert((0x2010, 0x3010), vis(beta_ns, 1));

        // Allocate Alpha's init (visible pid 1) SECOND.
        let alpha_ref = park_futex(
            alpha_mm,
            alpha_tid,
            alpha_serial,
            0x1010,
            0x3020,
            202,
            0x1111,
            0x80,
            0x7f00_1000,
            0x40_1000,
        );
        visible.insert((0x1010, 0x3020), vis(alpha_ns, 1));

        // Allocate a Beta-only child (visible pid 42) that does not exist in Alpha.
        let beta_child_key = ObjectWaitKey::new(42, 1).expect("beta child key");
        zone.bind_object_wait(beta_child_key, &ShortLockSpin, &|owned| {
            let _ = owned.into_parts();
        })
        .expect("bind beta child");
        let beta_child_guard = zone
            .object_wait(beta_child_key, &ShortLockSpin, &|owned| {
                let _ = owned.into_parts();
            })
            .expect("lock beta child");
        let beta_child_id = zone
            .alloc_record(make_id(beta_mm + 1, 9042, 9042, 0x2042, 0x3042))
            .expect("alloc beta child");
        visible.insert((0x2042, 0x3042), vis(beta_ns, 42));
        // SAFETY: exclusively owned unpublished record before park publication.
        unsafe {
            let ctx = zone.record(beta_child_id).ctx_mut();
            let mut words = ParkedContextWords::ZERO;
            words.frame[..15].copy_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 35, 0, 0, 0, 0x3333]);
            words.frame[15] = 0x40_3000;
            words.frame[18] = 0x7f00_3000;
            *ctx = words;
        }
        beta_child_guard
            .park(
                beta_child_guard.snapshot(),
                beta_child_id,
                OperationToken::new(42, 2).expect("token"),
            )
            .expect("park beta child");
        drop(beta_child_guard);

        let carrier = Arc::new(MappedCarrierZone { zone, visible });
        assert!(fixture.owner.bind_carrier_zone(carrier).is_ok());

        let open_native = |waiter: Option<carrick_el1_abi::RecordRef>, path: &[u8]| {
            let mut open_rec = record(
                fixture.table,
                HostFileOp::Openat,
                FDCWD,
                [carrick_abi::LINUX_O_RDONLY, 0, 0, 0],
                path,
                0,
            );
            fixture
                .dispatcher
                .serve_host_root_file(&alpha_resources, &mut open_rec, waiter)
                .expect("serve openat");
            let fd = host_file::reply(&open_rec).expect("open reply").result;
            if fd < 0 {
                return Err(fd);
            }
            let mut read_rec = record(fixture.table, HostFileOp::Read, fd as i32, [0; 4], &[], 256);
            fixture
                .dispatcher
                .serve_host_root_file(&alpha_resources, &mut read_rec, waiter)
                .expect("serve read");
            let reply = host_file::reply(&read_rec).expect("read reply");
            assert_eq!(reply.result as usize, reply.output.len());
            Ok(String::from_utf8(reply.output.to_vec()).expect("utf-8"))
        };

        // Alpha's /proc/1/syscall must be Alpha's init (202), never Beta's (0).
        assert_eq!(
            open_native(Some(alpha_ref), b"/proc/1/syscall"),
            Ok("202 0x1111 0x80 0x0 0x0 0x0 0x0 0x7f001000 0x401000\n".to_owned())
        );
        // Beta's /proc/1/syscall must be Beta's init (0), never Alpha's (202).
        assert_eq!(
            open_native(Some(beta_ref), b"/proc/1/syscall"),
            Ok("0 0x2222 0x1 0x0 0x0 0x0 0x0 0x7f002000 0x402000\n".to_owned())
        );
        // Beta-only pid 42 must not be visible from Alpha on either Native or Task sink.
        assert_eq!(
            open_native(Some(alpha_ref), b"/proc/42/syscall"),
            Err(carrick_abi::LINUX_ENOENT.guest_retval())
        );
        // Without a caller waiter, OpenSink::Native must fail closed (never first-container fallback).
        assert_eq!(
            open_native(None, b"/proc/1/syscall"),
            Err(carrick_abi::LINUX_ENOENT.guest_retval())
        );
        assert_eq!(
            root_openat(
                &mut fixture.dispatcher,
                b"/proc/42/syscall\0",
                carrick_abi::LINUX_O_RDONLY
            ),
            carrick_abi::LINUX_ENOENT.guest_retval()
        );
    }
}
