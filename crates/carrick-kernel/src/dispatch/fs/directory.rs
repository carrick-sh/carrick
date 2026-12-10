//! Directory operations: `getdents64`, `mkdirat`, `mknodat`, `linkat`,
//! `symlinkat`, `renameat`, `renameat2`, `unlinkat`, `readlinkat`.
use super::*;
use carrick_guest_mem::CurrentMmMemory;
use std::path::Path;

fn lock_tmpfile_offset(
    description: &crate::kernel::FileDescription,
) -> Result<impl Drop + '_, LinuxErrno> {
    crate::kernel::FileDescription::write_for_io(description).ok_or(LINUX_EBADF)
}

/// Encode the next repeatable portion without publishing a directory cursor.
pub(in crate::dispatch) fn directory_record_batch(
    entries: &[RootFsDirEntry],
    offset: usize,
    address: u64,
    capacity: usize,
) -> Result<(Vec<u8>, usize), DispatchError> {
    let transfer_limit = carrick_el1_abi::MM_PORTAL_MAX_BYTES as usize;
    let page_size = carrick_abi::LINUX_PAGE_SIZE as usize;
    let mut out = Vec::with_capacity(capacity.min(transfer_limit));
    let mut next = offset;
    let page_left = page_size - (address as usize % page_size);
    while next < entries.len() {
        let length = dirent64_record_len(&entries[next]);
        if length > capacity || length > transfer_limit {
            if out.is_empty() {
                return Err(DispatchError::Errno(LINUX_EINVAL));
            }
            break;
        }
        if out.len() + length > capacity.min(page_left).min(transfer_limit) {
            if !out.is_empty() {
                break;
            }
            // One record straddles a page. Prepare that whole record alone;
            // a later bad page must not revoke preceding complete records.
            append_dirent64_record(&entries[next], next + 1, &mut out);
            next += 1;
            break;
        }
        append_dirent64_record(&entries[next], next + 1, &mut out);
        next += 1;
    }
    Ok((out, next))
}

/// Dependency-free directory selection. The shared suspension owns the wait.
pub(crate) struct DirectoryReadOutput {
    target: OpenFile,
    _lease: crate::kernel::objects::FileDescriptionFdLease,
    address: GuestVa,
    length: usize,
}
impl std::fmt::Debug for DirectoryReadOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DirectoryReadOutput")
            .field("address", &self.address)
            .field("length", &self.length)
            .finish_non_exhaustive()
    }
}
impl PartialEq for DirectoryReadOutput {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.target.description, &other.target.description)
            && self.address == other.address
            && self.length == other.length
    }
}
impl Eq for DirectoryReadOutput {}
impl DirectoryReadOutput {
    pub(crate) fn publish(
        self,
        binding: crate::kernel::continuation::output::ExactCompletionBinding,
        kernel: &crate::kernel::KernelContext,
        fs: &FsView<'_>,
        memory: &mut impl CurrentMmMemory,
    ) -> Result<DispatchOutcome, DispatchError> {
        resources::with_captured_resources(kernel, || {
            fs.read_directory(
                DirectoryReadCaller::Owner { kernel, binding },
                memory,
                self.target,
                self._lease,
                self.address,
                self.length,
            )
        })
    }
}

/// Only authenticated execution authority can publish into owner memory.
/// Legacy task and carrier-buffer callers remain lease-free.
pub(in crate::dispatch) enum DirectoryReadCaller<'a> {
    Owner {
        kernel: &'a crate::kernel::KernelContext,
        binding: crate::kernel::continuation::output::ExactCompletionBinding,
    },
    LegacyTask(&'a crate::kernel::KernelContext),
    CarrierBuffer,
}
impl<'a> DirectoryReadCaller<'a> {
    fn task(&self) -> Option<&'a crate::kernel::KernelContext> {
        match self {
            Self::Owner { kernel, .. } | Self::LegacyTask(kernel) => Some(kernel),
            Self::CarrierBuffer => None,
        }
    }
    fn visible_self(&self) -> Option<u32> {
        self.task()
            .and_then(|kernel| super::IoCaller::Task(kernel).visible_self())
    }
}

pub(in crate::dispatch) struct RenameAtRequest<'a> {
    pub olddirfd: u64,
    pub oldpath: &'a str,
    pub newdirfd: u64,
    pub newpath: &'a str,
    pub flags: u64,
    pub target_tid: Option<crate::thread::ThreadId>,
}

impl<'a> FsView<'a> {
    /// Materialize `listing` for a getdents read and return its entries,
    /// with `.` and `..` first. The one listing owner for the dispatcher's
    /// `getdents64` and the native host-file venue's.
    pub(in crate::dispatch) fn directory_entries<'l>(
        &self,
        listing: &'l mut DirListing,
        path: &str,
        trusted_host_dir: Option<&TrustedHostDir>,
        offset: usize,
        visible_self: Option<u32>,
    ) -> &'l mut Vec<RootFsDirEntry> {
        // The listing is taken LAZILY on the first read (Linux lists at
        // getdents time, and a walk anchor that never reads pays
        // nothing): streamed off a trusted host dirfd when nothing
        // interferes, the exact layered merge otherwise.
        let is_self_fd = is_proc_self_fd_dir(path, visible_self);
        let is_self_fdinfo = is_proc_self_fdinfo_dir(path, visible_self);
        if (is_self_fd || is_self_fdinfo) && (offset == 0 || matches!(listing, DirListing::Pending))
        {
            *listing = DirListing::Fixed(self.proc_self_fd_entries(path, is_self_fdinfo));
        } else if matches!(listing, DirListing::Pending) {
            *listing = DirListing::Loaded(self.list_directory_entries(path, trusted_host_dir));
        }
        let entries = match listing {
            DirListing::Loaded(entries) | DirListing::Fixed(entries) => entries,
            DirListing::Pending => unreachable!("listing materialized above"),
        };

        // Real Linux getdents64 always returns `.` (self) and `..` (parent)
        // first. Synthesize them on the READ path only — NOT in
        // layered_directory_entries, which also backs the rmdir/unlinkat
        // emptiness check (two synthetic dot entries there made every empty
        // dir look non-empty → ENOTEMPTY broke `rm -rf`). Idempotent: prepend
        // once if absent.
        if entries.first().map(|e| e.name.as_str()) != Some(".") {
            let parent = std::path::Path::new(path)
                .parent()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|| "/".to_string());
            let dir_path = path.to_string();
            let dot_entry = |name: &str, p: String| RootFsDirEntry {
                name: name.to_string(),
                metadata: RootFsMetadata {
                    path: std::path::PathBuf::from(p),
                    kind: RootFsEntryKind::Directory,
                    mode: 0o755,
                    size: 0,
                },
                // "."/".." are skipped by scandir; ino unused → hash fallback.
                ino: 0,
            };
            entries.insert(0, dot_entry("..", parent));
            entries.insert(0, dot_entry(".", dir_path));
        }

        entries
    }

    /// `getdents64(2)` on one open directory description: the syscall
    /// handler and the native host-file venue share it.
    pub(in crate::dispatch) fn read_directory<M: CurrentMmMemory>(
        &self,
        caller: DirectoryReadCaller<'_>,
        memory: &mut M,
        target: OpenFile,
        lease: crate::kernel::objects::FileDescriptionFdLease,
        address: GuestVa,
        length: usize,
    ) -> Result<DispatchOutcome, DispatchError> {
        if memory.user_memory_venue() == carrick_guest_mem::UserMemoryVenue::Owner
            && !matches!(caller, DirectoryReadCaller::Owner { .. })
        {
            return Err(super::carrier_buffer_is_not_owner_memory());
        }
        let Some(mut open) = crate::kernel::FileDescription::write_for_io(&target.description)
        else {
            return Ok(DispatchOutcome::errno(LINUX_EBADF));
        };
        let OpenDescription::Directory {
            listing,
            offset,
            path,
            trusted_host_dir,
            ..
        } = &mut *open
        else {
            return Ok(DispatchOutcome::errno(LINUX_ENOTDIR));
        };
        let visible_self = caller.visible_self();
        let entries = self.directory_entries(
            listing,
            path,
            trusted_host_dir.as_ref(),
            *offset,
            visible_self,
        );

        let mut copied = 0;
        while *offset < entries.len() && copied < length {
            let Some(at) = address.raw().checked_add(copied as u64) else {
                return Ok(if copied > 0 {
                    DispatchOutcome::returned_len_or_errno(copied)
                } else {
                    DispatchOutcome::errno(LINUX_EFAULT)
                });
            };
            let (bytes, next) = match directory_record_batch(entries, *offset, at, length - copied)
            {
                Ok(batch) => batch,
                Err(_) if copied > 0 => break,
                Err(error) => return Err(error),
            };
            let result = if memory.user_memory_venue() == carrick_guest_mem::UserMemoryVenue::Owner
            {
                let Some(range) =
                    carrick_guest_mem::GuestWriteRange::new(GuestVa::new(at), bytes.len())
                else {
                    return Ok(if copied > 0 {
                        DispatchOutcome::returned_len_or_errno(copied)
                    } else {
                        DispatchOutcome::errno(LINUX_EFAULT)
                    });
                };
                let Some(kernel) = caller.task() else {
                    return Err(super::carrier_buffer_is_not_owner_memory());
                };
                match memory.prepare_write(&[range]) {
                    Ok(prepared) => {
                        let effect = match super::super::copyout::admit_effect(kernel) {
                            Ok(effect) => effect,
                            Err(cancelled) => return Ok(cancelled.into_outcome()),
                        };
                        prepared.commit(&[&bytes]);
                        Ok(Some(effect))
                    }
                    Err(error) => Err(error),
                }
            } else {
                memory
                    .write_bytes(at, &bytes)
                    .map(|()| None)
                    .map_err(carrick_guest_mem::MemoryPrepareError::Fault)
            };
            let effect = match result {
                Ok(effect) => effect,
                Err(error) => {
                    if let carrick_guest_mem::MemoryPrepareError::Limit(limit) = error {
                        return Err(DispatchError::MemoryPreparation(format!(
                            "directory record batch exceeds owner permit: {limit:?}"
                        )));
                    }
                    if let carrick_guest_mem::MemoryPrepareError::Fault(ref fault) = error
                        && !matches!(fault, carrick_guest_mem::MemoryError::OutOfBounds { .. })
                    {
                        return Err(DispatchError::MemoryPreparation(format!(
                            "directory copyout failed internally: {fault}"
                        )));
                    }
                    // Only real, complete records can become a short result. No
                    // cursor or lock crosses a wait after such a prefix.
                    if copied > 0 {
                        break;
                    }
                    use carrick_guest_mem::{
                        MemoryPrepareError, MemoryReadWait, MemorySupplyRequest,
                    };
                    let wait = match error {
                        MemoryPrepareError::OwnerWait(wait) => MemoryReadWait::Owner(wait),
                        // Keep the real physical producer. The runtime binds a
                        // directory suspension to the shared killable physical resume;
                        // relabeling this as an owner receipt would lose releases.
                        MemoryPrepareError::Physical(wait) => MemoryReadWait::Physical(wait),
                        MemoryPrepareError::Supply(MemorySupplyRequest::Metadata {
                            observed,
                            ..
                        }) => MemoryReadWait::Owner(observed),
                        MemoryPrepareError::Supply(request) => MemoryReadWait::Supply(request),
                        other => return Ok(crate::el1_delegation::owner_prepare_refusal(other)),
                    };
                    let DirectoryReadCaller::Owner { kernel: _, binding } = caller else {
                        return Err(super::carrier_buffer_is_not_owner_memory());
                    };
                    drop(open);
                    return Ok(crate::kernel::continuation::output::RetainedOutputCompletion::directory_read(
                        binding,
                        DirectoryReadOutput { target, _lease: lease, address, length },
                    ).suspend(wait));
                }
            };
            *offset = next;
            copied += bytes.len();
            // Cursor publication is part of the same admitted bounded effect
            // as the prepared copy. Never retain custody across another wait.
            drop(effect);
        }
        Ok(if copied == 0 && *offset < entries.len() {
            DispatchOutcome::errno(LINUX_EINVAL)
        } else {
            DispatchOutcome::returned_len_or_errno(copied)
        })
    }

    /// Whether a raw `getdirentries64` stream off `trusted`'s fd IS the exact
    /// guest listing of `dir_path` — i.e. no other layer contributes a name to
    /// it and every `d_type` the stream reports is the guest-visible type.
    ///
    /// Both anchors qualify, under the proof their own layer already carries:
    ///
    /// - `MergedUpper`: the scratch tree is the merged truth (rootfs
    ///   materialized, deletions are real unlinks), so only a MARKER node (an
    ///   AF_UNIX socket or `mknod` device — a regular file whose guest type
    ///   lives in an xattr) can make the stream lie, which
    ///   `dir_has_overlay_interference` answers root-wide.
    /// - `ImmutableLower`: the anchor was minted only after
    ///   `fast_nofollow_absent(dir)` proved the sparse upper holds NOTHING at
    ///   this directory and has published no whiteout anywhere, so the upper
    ///   can contribute neither an addition nor a deletion below it and the
    ///   lower's own stream is the whole merged listing. The proof is bound to
    ///   the fork-shared structural generation stamped into the anchor: any
    ///   later create/unlink/rename/copy-up — in this process or a sibling —
    ///   retires it and the listing falls back to the layered merge. The lower
    ///   is itself a host backend, so it gets the SAME marker-node question as
    ///   the upper, asked of the lower's own root.
    ///
    /// `d_ino` needs no separate argument: a lower entry's guest `st_ino` IS
    /// its host inode in the layer cache (`RootFs::directory_entries` reports
    /// exactly that from its per-child `real_stat`), which is the number the
    /// stream already carries.
    fn trusted_dir_stream_is_exact(&self, trusted: &TrustedHostDir, dir_path: &str) -> bool {
        if trusted.is_merged_upper() {
            return !self
                .fs
                .rootfs_vfs
                .overlay
                .dir_has_overlay_interference(dir_path);
        }
        if !trusted.namespace_is_current_against(self.fs.rootfs_vfs.overlay.structural_generation())
        {
            return false;
        }
        self.fs
            .rootfs_vfs
            .rootfs
            .as_ref()
            .and_then(|rootfs| rootfs.immutable_backend())
            .is_some_and(|lower| !FsBackend::dir_has_overlay_interference(lower, dir_path))
    }

    /// List a directory for a guest read (`getdents64`, or an `lseek` that
    /// needs the entry count). A trusted dirfd whose layer provably owns the
    /// whole listing is STREAMED (one readdir batch — d_name/d_type/d_ino
    /// straight off the kernel, zero per-child stats, see
    /// [`Self::trusted_dir_stream_is_exact`]); everything else takes the exact
    /// layered merge by path. Runs on the first read of a description and
    /// again after an lseek-0 rewind.
    pub(super) fn list_directory_entries(
        &self,
        dir_path: &str,
        trusted: Option<&TrustedHostDir>,
    ) -> Vec<RootFsDirEntry> {
        let streamed = match trusted {
            Some(trusted) if self.trusted_dir_stream_is_exact(trusted, dir_path) => {
                carrick_vfs::fs_backend::read_plain_host_dir_entries(trusted.fd.raw(), dir_path)
            }
            _ => None,
        };
        let mut entries = match streamed {
            Some(list) => list,
            // Interference (marker nodes), a stream surprise (DT_UNKNOWN) or
            // an untrusted description: the layered path classifies each
            // child exactly. A directory deleted or renamed away since the
            // open reads as empty by its stale path — Linux would list the
            // inode's live contents; only the trusted stream matches that.
            None => carrick_vfs::fs_backend::try_layered_stream_dirents(
                self.fs.rootfs_vfs.overlay.as_ref(),
                self.fs.rootfs_vfs.rootfs.as_ref(),
                dir_path,
            )
            .unwrap_or_else(|| {
                carrick_vfs::overlay::layered_directory_entries(
                    self.fs.rootfs_vfs.overlay.as_ref(),
                    self.fs.rootfs_vfs.rootfs.as_ref(),
                    dir_path,
                )
                .unwrap_or_default()
            }),
        };
        if self.fs.rootfs_vfs.has_origin_inodes() {
            let prefix = dir_path.trim_end_matches('/');
            for entry in &mut entries {
                if let Some(guest_ino) = self.fs.rootfs_vfs.guest_ino_for_upper_ino(entry.ino) {
                    let child_path = if prefix.is_empty() {
                        format!("/{}", entry.name)
                    } else {
                        format!("{prefix}/{}", entry.name)
                    };
                    if self
                        .fs
                        .rootfs_vfs
                        .overlay
                        .lookup_kind(&child_path)
                        .is_some()
                    {
                        entry.ino = guest_ino;
                    }
                }
            }
        }
        self.inject_mount_dir_entries(dir_path, &mut entries);
        if entries.first().map(|e| e.name.as_str()) != Some(".") {
            let mut full = Vec::with_capacity(entries.len() + 2);
            let parent = std::path::Path::new(dir_path)
                .parent()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|| "/".to_string());
            let dir_path_owned = dir_path.to_string();
            let dot_entry = |name: &str, p: String| RootFsDirEntry {
                name: name.to_string(),
                metadata: RootFsMetadata {
                    path: std::path::PathBuf::from(p),
                    kind: RootFsEntryKind::Directory,
                    mode: 0o755,
                    size: 0,
                },
                ino: 0,
            };
            full.push(dot_entry(".", dir_path_owned));
            full.push(dot_entry("..", parent));
            full.extend(entries);
            full
        } else {
            entries
        }
    }

    /// Inject entries for mounts registered below `dir_path` so that injected
    /// mount points (such as `/data`) appear in parent directory readdir listings
    /// even when the underlying image has no such directory.
    pub(super) fn inject_mount_dir_entries(
        &self,
        dir_path: &str,
        entries: &mut Vec<RootFsDirEntry>,
    ) {
        let mount_children = self.fs.vfs_mounts.mount_children_of(dir_path);
        for child in mount_children {
            let child_kind = match child.kind {
                carrick_vfs::EntryKind::Directory => RootFsEntryKind::Directory,
                carrick_vfs::EntryKind::Symlink => RootFsEntryKind::Symlink,
                carrick_vfs::EntryKind::Fifo => RootFsEntryKind::Fifo,
                carrick_vfs::EntryKind::Socket => RootFsEntryKind::Socket,
                carrick_vfs::EntryKind::CharDevice => RootFsEntryKind::CharDevice,
                carrick_vfs::EntryKind::File => RootFsEntryKind::File,
            };
            if let Some(existing) = entries.iter_mut().find(|e| e.name == child.name) {
                existing.metadata.kind = child_kind;
            } else {
                let metadata = RootFsMetadata {
                    path: std::path::Path::new(dir_path).join(&child.name),
                    kind: child_kind,
                    mode: if child_kind == RootFsEntryKind::Directory {
                        0o755
                    } else {
                        0o644
                    },
                    size: 0,
                };
                entries.push(RootFsDirEntry {
                    name: child.name,
                    ino: 0,
                    metadata,
                });
            }
        }
    }

    /// Materialize an ANONYMOUS file fd (an `O_TMPFILE`/`memfd_create` inode that
    /// has no name in any directory) to `target` in the writable overlay. This
    /// is what `linkat(AT_FDCWD, "/proc/self/fd/<n>", AT_FDCWD, target,
    /// AT_SYMLINK_FOLLOW)` does on Linux: the magic `/proc/self/fd` symlink, when
    /// FOLLOWED, names the unnamed inode and gives it a directory entry, copying
    /// nothing — the inode is the SAME. carrick has no shared-inode primitive for
    /// the in-memory backing and the host anon inode is unlinked, so it
    /// materializes a fresh target from the fd's LIVE bytes + creation mode (the
    /// O_TMPFILE test only stats size + mode, never inode identity).
    ///
    /// Returns `None` if `fd` is not such an anonymous file (the caller falls
    /// through to ordinary hard-link handling), else the create result. The mode
    /// is the fd's stored creation mode (already `& ~umask` from open time), and
    /// the size is whatever the guest has written so far.
    fn materialize_anon_fd_to(&self, fd: i32, target: &str) -> Option<Result<(), LinuxErrno>> {
        enum Source {
            Host {
                fd: HostFdRef,
                description: Arc<crate::kernel::FileDescription>,
            },
            Memory(FileContents),
        }

        let open_file = self.open_file(fd)?;
        let desc = crate::kernel::FileDescription::read_for_io(&open_file.description)?;
        let (source, mode) = match &*desc {
            OpenDescription::HostFile {
                host_fd, metadata, ..
            } if is_anon_overlay_path(&metadata.path.to_string_lossy()) => (
                Source::Host {
                    fd: host_fd.clone(),
                    description: Arc::clone(&open_file.description),
                },
                metadata.mode & 0o7777,
            ),
            OpenDescription::File {
                path,
                contents,
                metadata,
                ..
            } if is_anon_overlay_path(path.as_str()) => {
                (Source::Memory(contents.clone()), metadata.mode & 0o7777)
            }
            _ => return None,
        };
        drop(desc);

        // Stage under a separate name. Publishing the target after all
        // writes succeed keeps a failing copy from leaving a partial link.
        let mut nonce = [0; 16];
        if getrandom::fill(&mut nonce).is_err() {
            return Some(Err(carrick_abi::LINUX_EIO));
        }
        let id = u128::from_ne_bytes(nonce);
        let (parent, _) = target.rsplit_once('/')?;
        let temp = format!("{parent}/.carrick-link-{id:032x}");
        let vfs = &self.fs.rootfs_vfs;
        let backend = &vfs.overlay;
        let map_error = |error| match error {
            carrick_vfs::fs_backend::BackendError::Host(errno)
            | carrick_vfs::fs_backend::BackendError::Namespace(errno) => errno,
            _ => LINUX_EROFS,
        };
        Some(
            vfs.with_paths_topology_admission(&[&temp, target], |_permit| {
                if vfs.lookup_nofollow(target).is_ok() || vfs.lookup_nofollow(&temp).is_ok() {
                    return Err(LINUX_EEXIST);
                }
                let size = match &source {
                    Source::Host { fd, .. } => {
                        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
                        unsafe { libc::fstat(fd.raw(), &mut stat) }.host_syscall_errno()?;
                        u64::try_from(stat.st_size).map_err(|_| carrick_abi::LINUX_EOVERFLOW)?
                    }
                    Source::Memory(contents) => contents.len()?,
                };
                let size = usize::try_from(size).map_err(|_| carrick_abi::LINUX_EOVERFLOW)?;
                backend.create_file(&temp).map_err(map_error)?;
                vfs.dentry_cache.entry_created(&temp, None);
                let result = (|| {
                    const CHUNK_BYTES: usize = 64 * 1024;
                    let mut scratch = vec![0; size.min(CHUNK_BYTES)];
                    let mut offset = 0;
                    let offset_lock = match &source {
                        Source::Host { description, .. } => Some(lock_tmpfile_offset(description)?),
                        Source::Memory(_) => None,
                    };
                    let seek = |fd: &HostFdRef, offset, whence| loop {
                        let next = unsafe { libc::lseek(fd.raw(), offset, whence) };
                        match next.host_syscall_errno() {
                            Ok(next) => break Ok(next),
                            Err(errno) if errno == LINUX_EINTR => continue,
                            Err(errno) => break Err(errno),
                        }
                    };
                    let saved_offset = match &source {
                        Source::Host { fd, .. } => Some(seek(fd, 0, libc::SEEK_CUR)?),
                        Source::Memory(_) => None,
                    };
                    let copy_result = (|| {
                        while offset < size {
                            // Host anonymous files retain sparse extents. Seek to
                            // populated data instead of walking a huge ftruncate'd
                            // hole one 64 KiB read at a time.
                            let extent_end = match &source {
                                Source::Host { fd, .. } => {
                                    let data = loop {
                                        let next = carrick_portable::lseek_sparse(
                                            fd.raw(),
                                            offset as libc::off_t,
                                            carrick_portable::SparseSeek::Data,
                                        );
                                        match next.host_syscall_errno() {
                                            Ok(next) => break Some(next as usize),
                                            Err(errno) if errno == LINUX_EINTR => continue,
                                            Err(errno) if errno == carrick_abi::LINUX_ENXIO => {
                                                break None;
                                            }
                                            Err(errno) => return Err(errno),
                                        }
                                    };
                                    let Some(data) = data else { break };
                                    offset = data;
                                    loop {
                                        let next = carrick_portable::lseek_sparse(
                                            fd.raw(),
                                            offset as libc::off_t,
                                            carrick_portable::SparseSeek::Hole,
                                        );
                                        match next.host_syscall_errno() {
                                            Ok(next) => break (next as usize).min(size),
                                            Err(errno) if errno == LINUX_EINTR => continue,
                                            Err(errno) => return Err(errno),
                                        }
                                    }
                                }
                                // In-memory anonymous files are already capped by
                                // MAX_IN_MEMORY_FILE_SIZE and do not retain sparse
                                // extent metadata.
                                Source::Memory(_) => size,
                            };
                            if offset >= extent_end {
                                break;
                            }
                            let count = scratch.len().min(extent_end - offset);
                            let bytes = &mut scratch[..count];
                            let read = match &source {
                                Source::Host { fd, .. } => loop {
                                    let read = unsafe {
                                        libc::pread(
                                            fd.raw(),
                                            bytes.as_mut_ptr().cast(),
                                            bytes.len(),
                                            offset as libc::off_t,
                                        )
                                    };
                                    match read.host_syscall_errno() {
                                        Ok(read) => break read as usize,
                                        Err(errno) if errno == LINUX_EINTR => continue,
                                        Err(errno) => return Err(errno),
                                    }
                                },
                                Source::Memory(contents) => {
                                    contents.read_at(offset as u64, bytes)?
                                }
                            };
                            if read == 0 {
                                break;
                            }
                            if bytes[..read].iter().any(|byte| *byte != 0) {
                                backend
                                    .write_file_range(&temp, offset, &bytes[..read], offset + read)
                                    .map_err(map_error)?;
                            }
                            offset += read;
                        }
                        Ok(())
                    })();
                    let restore_result = match (&source, saved_offset) {
                        (Source::Host { fd, .. }, Some(saved)) => {
                            seek(fd, saved, libc::SEEK_SET).map(|_| ())
                        }
                        _ => Ok(()),
                    };
                    drop(offset_lock);
                    if let Err(errno) = restore_result {
                        return Err(errno);
                    }
                    copy_result?;
                    // Extend across a trailing hole without creating data blocks.
                    backend
                        .write_file_range(&temp, 0, &[], size)
                        .map_err(map_error)?;
                    // Use the guest creation mode, including bits the host can
                    // strip from the anonymous inode's mode.
                    backend.set_mode(&temp, mode).map_err(map_error)?;
                    match backend
                        .rename_overlay_entry(&temp, target)
                        .map_err(map_error)?
                    {
                        carrick_vfs::fs_backend::OverlayRenameOutcome::Renamed => {
                            vfs.dentry_cache.entry_moved(&temp, target, None);
                            Ok(())
                        }
                        _ => Err(carrick_abi::LINUX_EIO),
                    }
                })();
                if result.is_err() {
                    backend.remove_entry_checked(&temp).map_err(map_error)?;
                    vfs.dentry_cache.entry_removed(&temp, None);
                }
                result
            })
            .and_then(std::convert::identity),
        )
    }

    pub(in crate::dispatch) fn rename_paths(
        &self,
        context: Option<&crate::kernel::KernelContext>,
        request: RenameAtRequest<'_>,
    ) -> Result<DispatchOutcome, DispatchError> {
        const RENAME_NOREPLACE: u64 = 1;
        const RENAME_EXCHANGE: u64 = 2;
        let RenameAtRequest {
            olddirfd,
            oldpath,
            newdirfd,
            newpath,
            flags,
            target_tid,
        } = request;
        let old = oldpath;
        let new_path = newpath;
        if old.is_empty() || new_path.is_empty() {
            return Ok(DispatchOutcome::errno(LINUX_ENOENT));
        }
        let resolved_old = self.resolve_at_path(olddirfd, old)?;
        let resolved_new = self.resolve_at_path(newdirfd, new_path)?;
        if self.mutation_path_needs_task(context, &resolved_old)
            || self.mutation_path_needs_task(context, &resolved_new)
        {
            return Ok(DispatchOutcome::errno(carrick_abi::LINUX_ENOSYS));
        }
        if let Some(context) = context
            && (self.is_synthetic_virtual_path(context, &resolved_old)?
                || self.is_synthetic_virtual_path(context, &resolved_new)?)
        {
            return Ok(DispatchOutcome::errno(LINUX_EROFS));
        }
        // RENAME_EXCHANGE: atomically swap two EXISTING entries. Both must
        // exist (a missing side → ENOENT, renameat201 case 3); the swap lands
        // in the writable overlay backend, which preserves each entry's
        // mode/contents (renameat202). EXCHANGE that touches a VFS mount
        // (/dev/shm, bind mounts) is not supported by the overlay swap → EINVAL.
        if flags & RENAME_EXCHANGE != 0 {
            if self.fs.vfs_mounts.resolve(&resolved_old).is_some()
                || self.fs.vfs_mounts.resolve(&resolved_new).is_some()
            {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            }
            let old_exists = self.layered_metadata(&resolved_old).is_ok();
            let new_exists = self.layered_metadata(&resolved_new).is_ok();
            if !old_exists || !new_exists {
                return Ok(DispatchOutcome::errno(LINUX_ENOENT));
            }
            if context.is_none()
                && (!self.native_rename_source_supported(&resolved_old)
                    || !self.native_rename_source_supported(&resolved_new))
            {
                // An effect-free verdict (EXDEV for a lower-backed
                // directory) needs no name publication: answer it on every
                // caller. Only a swap that would move entries stays refused.
                if let Err(errno) = self
                    .fs
                    .rootfs_vfs
                    .exchange_admission(&resolved_old, &resolved_new)
                {
                    return Ok(DispatchOutcome::errno(errno));
                }
                return Ok(DispatchOutcome::errno(carrick_abi::LINUX_ENOSYS));
            }
            return match self.fs.rootfs_vfs.exchange_with_flags_and_publish(
                &resolved_old,
                &resolved_new,
                || {
                    let (moved_executable, replaced_executable) =
                        self.executable_object_ids_for_rename(&resolved_old, &resolved_new);
                    let same_executable_object =
                        moved_executable.is_some() && moved_executable == replaced_executable;
                    let moved_directory = self
                        .layered_metadata(&resolved_old)
                        .is_ok_and(|metadata| metadata.kind == RootFsEntryKind::Directory);
                    let replaced_directory = self
                        .layered_metadata(&resolved_new)
                        .is_ok_and(|metadata| metadata.kind == RootFsEntryKind::Directory);
                    let kinds = if self.fs.inotify_registry.is_empty() {
                        (false, false)
                    } else {
                        (
                            self.inotify_path_kind(&resolved_old).unwrap_or(false),
                            self.inotify_path_kind(&resolved_new).unwrap_or(false),
                        )
                    };
                    (
                        moved_executable,
                        replaced_executable,
                        same_executable_object,
                        moved_directory,
                        replaced_directory,
                        kinds,
                    )
                },
                |(
                    moved_executable,
                    replaced_executable,
                    same_executable_object,
                    moved_directory,
                    replaced_directory,
                    (old_is_dir, new_is_dir),
                )| {
                    if !same_executable_object && (moved_directory || replaced_directory) {
                        self.notify_executable_directory_exchange(&resolved_old, &resolved_new);
                    }
                    if !same_executable_object && let Some(object_id) = moved_executable {
                        self.notify_executable_rename(object_id, &resolved_old, &resolved_new);
                    }
                    if !same_executable_object && let Some(object_id) = replaced_executable {
                        self.notify_executable_rename(object_id, &resolved_new, &resolved_old);
                    }
                    if !self.fs.inotify_registry.is_empty() {
                        // A swap is two moves: each name now holds the other's
                        // object, so emit IN_MOVED_FROM/IN_MOVED_TO for both
                        // directions, cookie-tied per direction.
                        self.inotify_move(&resolved_old, &resolved_new, old_is_dir);
                        self.inotify_move(&resolved_new, &resolved_old, new_is_dir);
                    }
                    if let Some(context) = context {
                        self.dnotify_child_for_tid(
                            context,
                            &resolved_old,
                            LinuxDnotifyMask::RENAME,
                            target_tid,
                        );
                    }
                    Ok(DispatchOutcome::Returned { value: 0 })
                },
            ) {
                Ok(outcome) => outcome,
                Err(errno) => Ok(DispatchOutcome::errno(errno)),
            };
        }
        let no_replace = flags & RENAME_NOREPLACE != 0;
        if context.is_none()
            && self.fs.vfs_mounts.resolve(&resolved_old).is_none()
            && self.layered_lstat(&resolved_old).is_ok()
            && !self.native_rename_source_supported(&resolved_old)
        {
            // A mounted or injected target has its own verdict on the full
            // path (EXDEV, or detaching an injection): keep it refused.
            if self.fs.vfs_mounts.resolve(&resolved_new).is_some() {
                return Ok(DispatchOutcome::errno(carrick_abi::LINUX_ENOSYS));
            }
            // A native caller cannot publish a directory move into the task's
            // cwd and open-name index, but every effect-free verdict (EXDEV
            // for a lower-backed directory, ENOTDIR, EEXIST, ...) is the same
            // answer the full path gives under the same admission (#3577).
            return Ok(
                match self
                    .fs
                    .rootfs_vfs
                    .rename_admission(&resolved_old, &resolved_new, no_replace)
                {
                    Ok(carrick_vfs::vfs::rootfs::RenameAdmission::SameObject) => {
                        DispatchOutcome::Returned { value: 0 }
                    }
                    Ok(carrick_vfs::vfs::rootfs::RenameAdmission::Moves) => {
                        DispatchOutcome::errno(carrick_abi::LINUX_ENOSYS)
                    }
                    Err(errno) => DispatchOutcome::errno(errno),
                },
            );
        }
        // Renaming OVER an OVERRIDABLE single-file injection (/etc/services,
        // /etc/resolv.conf) DETACHES it: the read-only synthetic mount would
        // EROFS on the rename target. Record the override so the new path falls
        // through to the writable overlay (after this, `resolve(&resolved_new)`
        // returns None and the rename lands in the overlay below).
        if let Some(mnew) = self.fs.vfs_mounts.resolve(&resolved_new)
            && mnew.vfs.overridable()
        {
            self.fs.vfs_mounts.override_path(&resolved_new);
        }
        let mold = self.fs.vfs_mounts.resolve(&resolved_old);
        let mnew = self.fs.vfs_mounts.resolve(&resolved_new);
        match (mold, mnew) {
            (Some(mold), Some(mnew)) => {
                if mold.point != mnew.point {
                    return Ok(DispatchOutcome::errno(crate::linux_abi::LINUX_EXDEV));
                }
                if no_replace && mnew.vfs.lookup(&mnew.full_path).is_ok() {
                    return Ok(DispatchOutcome::errno(LINUX_EEXIST));
                }
                if context.is_none() {
                    return Ok(DispatchOutcome::errno(carrick_abi::LINUX_ENOSYS));
                }
                // Mounted VFS renames use that mount's own namespace
                // authority. RootFs snapshots are captured only after its
                // separate admission below.
                let (moved_executable, replaced_executable) =
                    self.executable_object_ids_for_rename(&resolved_old, &resolved_new);
                let same_executable_object =
                    moved_executable.is_some() && moved_executable == replaced_executable;
                let moved_directory = self
                    .layered_metadata(&resolved_old)
                    .is_ok_and(|metadata| metadata.kind == RootFsEntryKind::Directory);
                return match mnew.vfs.rename(&mold.full_path, &mnew.full_path) {
                    Ok(()) => {
                        if !same_executable_object && moved_directory {
                            self.notify_executable_directory_rename(&resolved_old, &resolved_new);
                        }
                        if !same_executable_object && let Some(object_id) = moved_executable {
                            self.notify_executable_rename(object_id, &resolved_old, &resolved_new);
                        }
                        if !same_executable_object && let Some(object_id) = replaced_executable {
                            self.notify_executable_unlink(object_id, &resolved_new);
                        }
                        Ok(DispatchOutcome::Returned { value: 0 })
                    }
                    Err(errno) => Ok(DispatchOutcome::errno(errno)),
                };
            }
            (Some(_), None) | (None, Some(_)) => {
                return Ok(DispatchOutcome::errno(crate::linux_abi::LINUX_EXDEV));
            }
            (None, None) => {}
        }
        match self.fs.rootfs_vfs.rename_with_flags_and_publish(
            &resolved_old,
            &resolved_new,
            no_replace,
            |source_kind| {
                let (moved_executable, replaced_executable) =
                    self.executable_object_ids_for_rename(&resolved_old, &resolved_new);
                let same_executable_object =
                    moved_executable.is_some() && moved_executable == replaced_executable;
                let moved_directory = source_kind == Some(RootFsEntryKind::Directory)
                    || (source_kind == Some(RootFsEntryKind::Symlink)
                        && self
                            .layered_metadata(&resolved_old)
                            .is_ok_and(|metadata| metadata.kind == RootFsEntryKind::Directory));
                let dnotify_rename_watched = !self.fs.dnotify_registry.lock().is_empty();
                let moved_is_dir = if self.fs.inotify_registry.is_empty() && !dnotify_rename_watched
                {
                    false
                } else {
                    self.inotify_path_kind(&resolved_old).unwrap_or(false)
                };
                (
                    moved_executable,
                    replaced_executable,
                    same_executable_object,
                    moved_directory,
                    moved_is_dir,
                )
            },
            |(
                moved_executable,
                replaced_executable,
                same_executable_object,
                moved_directory,
                moved_is_dir,
            ),
             outcome| match outcome {
                carrick_vfs::vfs::rootfs::RenameOutcome::SameObject => {
                    Ok(DispatchOutcome::Returned { value: 0 })
                }
                carrick_vfs::vfs::rootfs::RenameOutcome::Renamed => {
                    if !same_executable_object && moved_directory {
                        self.notify_executable_directory_rename(&resolved_old, &resolved_new);
                    }
                    if !same_executable_object && let Some(object_id) = moved_executable {
                        self.notify_executable_rename(object_id, &resolved_old, &resolved_new);
                    }
                    if !same_executable_object && let Some(object_id) = replaced_executable {
                        self.notify_executable_unlink(object_id, &resolved_new);
                    }
                    if !self.fs.inotify_registry.is_empty() {
                        self.inotify_move(&resolved_old, &resolved_new, moved_is_dir);
                        self.inotify_self(&resolved_old, carrick_abi::LINUX_IN_MOVE_SELF);
                        self.fs
                            .inotify_registry
                            .rename_path(&resolved_old, &resolved_new);
                    }
                    if let Some(context) = context {
                        if moved_is_dir {
                            self.dnotify_child_for_tid(
                                context,
                                &resolved_old,
                                LinuxDnotifyMask::RENAME,
                                target_tid,
                            );
                        }
                        let cwd = self.cwd();
                        if cwd == resolved_old {
                            self.set_cwd(&resolved_new);
                        } else if cwd.starts_with(&resolved_old)
                            && cwd.as_bytes().get(resolved_old.len()) == Some(&b'/')
                        {
                            let rest = &cwd[resolved_old.len() + 1..];
                            self.set_cwd(&format!("{resolved_new}/{rest}"));
                        }
                        self.rename_open_paths(&resolved_old, &resolved_new);
                    }
                    crate::el1_inotify::invalidate_name_cache_all();
                    Ok(DispatchOutcome::Returned { value: 0 })
                }
            },
        ) {
            Ok(outcome) => outcome,
            Err(errno) => Ok(DispatchOutcome::errno(errno)),
        }
    }

    fn native_rename_source_supported(&self, path: &str) -> bool {
        // Native callers have no indexed host FileTable or mutable TaskFs
        // row here. Physical non-directory rootfs names (upper or lower)
        // need neither; symlinks whose target is a directory still take
        // the directory-rename path.
        if !self.fs.rootfs_vfs.overlay.serves_dentry_cache() {
            return false;
        }
        match self.layered_lstat(path) {
            Ok(md) if md.kind == RootFsEntryKind::File => true,
            Ok(md) if md.kind == RootFsEntryKind::Symlink => !self
                .layered_metadata(path)
                .is_ok_and(|target| target.kind == RootFsEntryKind::Directory),
            _ => false,
        }
    }

    pub(in crate::dispatch) fn mkdir_path(
        &self,
        context: Option<&crate::kernel::KernelContext>,
        dirfd: u64,
        path: &str,
        mode: u64,
    ) -> Result<DispatchOutcome, DispatchError> {
        if path.is_empty() {
            return Ok(DispatchOutcome::errno(LINUX_ENOENT));
        }
        let ends_with_dot = path == "."
            || path.ends_with("/.")
            || path.trim_end_matches('/').ends_with("/.")
            || path.trim_end_matches('/') == "."
            || path == ".."
            || path.ends_with("/..")
            || path.trim_end_matches('/').ends_with("/..")
            || path.trim_end_matches('/') == "..";
        let had_trailing_slash = path.len() > 1 && path.ends_with('/');
        let resolved = self.resolve_at_path(dirfd, path)?;
        if self.mutation_path_needs_task(context, &resolved) {
            return Ok(DispatchOutcome::errno(LINUX_ENOSYS));
        }
        if ends_with_dot || had_trailing_slash {
            let followed = self
                .canonicalize_following(&resolved)
                .unwrap_or_else(|_| resolved.clone());
            match self.layered_metadata(&followed) {
                Ok(md) => {
                    if md.kind == RootFsEntryKind::Directory {
                        if ends_with_dot {
                            return Ok(DispatchOutcome::errno(LINUX_EEXIST));
                        }
                    } else {
                        return Ok(DispatchOutcome::errno(LINUX_ENOTDIR));
                    }
                }
                Err(_) if ends_with_dot => return Ok(DispatchOutcome::errno(LINUX_ENOENT)),
                _ => {}
            }
        }
        if let Some(context) = context
            && self.is_synthetic_virtual_path(context, &resolved)?
        {
            return Ok(DispatchOutcome::errno(LINUX_EEXIST));
        }
        if let Some(m) = self.fs.vfs_mounts.resolve(&resolved) {
            let creds = self.cred_snapshot();
            let create_mode = (mode as u32 & 0o7777) & !(creds.umask & 0o777);
            return match m.vfs.mkdir(&m.full_path, create_mode) {
                Ok(()) => {
                    let _ = m
                        .vfs
                        .chown(&m.full_path, Some(creds.euid), Some(creds.egid), false);
                    self.inotify_child(&resolved, carrick_abi::LINUX_IN_CREATE, true);
                    self.mutation_dnotify_child(context, &resolved, LinuxDnotifyMask::CREATE);
                    Ok(DispatchOutcome::Returned { value: 0 })
                }
                Err(errno) => Ok(DispatchOutcome::errno(errno)),
            };
        }
        if !self.guest_dac_root_bypass()
            && self.layered_metadata(&resolved).is_err()
            && let Some(parent) = Path::new(&resolved).parent()
            && !self.guest_can_modify_dir(&display_rootfs_path(parent))
        {
            return Ok(DispatchOutcome::errno(LINUX_EACCES));
        }
        let creds = self.cred_snapshot();
        let mut create_mode = (mode as u32 & 0o7777) & !(creds.umask & 0o777);
        let mut owner_gid = creds.egid;
        const S_ISGID: u32 = 0o2000;
        match self
            .fs
            .rootfs_vfs
            .with_mkdir_transaction(&resolved, |permit| {
                let mut inherited_gid = false;
                let parent_info = permit.parent(&resolved).ok_or(LINUX_EINVAL)?;
                if let Some(ref pfd) = parent_info.parent_fd {
                    use std::os::fd::AsRawFd;
                    let mut st: libc::stat = unsafe { core::mem::zeroed() };
                    if unsafe { libc::fstat(pfd.as_raw_fd(), &mut st) } == 0 {
                        let (xattr_mode, _, xattr_gid, _) =
                            carrick_vfs::fs_backend::host::fd_carrick_meta(pfd.as_raw_fd());
                        let pmode = xattr_mode.unwrap_or(st.st_mode as u32);
                        if pmode & S_ISGID != 0 {
                            create_mode |= S_ISGID;
                            owner_gid = xattr_gid.unwrap_or(carrick_abi::NsGid::new(st.st_gid));
                            inherited_gid = true;
                        }
                    }
                } else if let Some(parent) = Path::new(&resolved).parent() {
                    let parent_str = display_rootfs_path(parent);
                    if let Ok(pmd) = self.layered_metadata(&parent_str)
                        && pmd.mode & S_ISGID != 0
                    {
                        create_mode |= S_ISGID;
                        if let Some((_, pgid)) = self.fs.rootfs_vfs.overlay.get_owner(&parent_str) {
                            owner_gid = pgid;
                            inherited_gid = true;
                        }
                    }
                }
                match self
                    .fs
                    .rootfs_vfs
                    .mkdir_admitted(permit, &resolved, create_mode)
                {
                    Ok(()) => {
                        if create_mode & 0o700 != 0o700 {
                            let _ = self.fs.rootfs_vfs.set_mode(&resolved, create_mode);
                        }
                        if !creds.euid.is_root() || !owner_gid.is_root() || inherited_gid {
                            let _ = self.fs.rootfs_vfs.set_owner(
                                &resolved,
                                Some(creds.euid),
                                Some(owner_gid),
                            );
                        }
                        self.inotify_child(&resolved, carrick_abi::LINUX_IN_CREATE, true);
                        self.mutation_dnotify_child(context, &resolved, LinuxDnotifyMask::CREATE);
                        Ok(DispatchOutcome::Returned { value: 0 })
                    }
                    Err(errno) => Ok(DispatchOutcome::errno(errno)),
                }
            }) {
            Ok(outcome) => outcome,
            Err(errno) => Ok(DispatchOutcome::errno(errno)),
        }
    }

    define_syscall! {
        fn getdents64(this, cx, fd: Fd, dirp: GuestPtr, count: u64) {
            let length = usize::try_from(count).map_err(|_| DispatchError::LengthTooLarge(count))?;
            let Some(target) = this.open_file(fd.0) else { return Ok(DispatchOutcome::errno(LINUX_EBADF)); };
            let Some(lease) = target.description.retain_fd_lease() else { return Ok(DispatchOutcome::errno(LINUX_EBADF)); };
            let caller = if cx.memory.user_memory_venue() == carrick_guest_mem::UserMemoryVenue::Owner {
                let binding = crate::kernel::continuation::output::ExactCompletionBinding::capture(cx.kernel, cx.execution_lease)
                    .map_err(DispatchError::CompletionInvariant)?;
                DirectoryReadCaller::Owner { kernel: cx.kernel, binding }
            } else {
                DirectoryReadCaller::LegacyTask(cx.kernel)
            };
            this.read_directory(
                caller,
                &mut *cx.memory,
                target,
                lease,
                GuestVa::new(dirp.0),
                length,
            )
        }

        fn readlinkat(this, cx, dirfd: u64, pathname: GuestPtr, buf: GuestPtr, bufsiz: u64) {
            let pathname = pathname.0;
            let buffer = buf.0;
            let buffer_size =
                usize::try_from(bufsiz).map_err(|_| DispatchError::LengthTooLarge(bufsiz))?;
            if buffer_size == 0 {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            }

            let path = read_guest_c_string(&*cx.memory, pathname)?;
            if let Err(errno) = this.readlink_trailing_slash(carrick_fd_core::Fd(dirfd as i32), &path) {
                return Ok(DispatchOutcome::errno(errno));
            }
            // An empty pathname with an O_PATH|O_NOFOLLOW dirfd naming a SYMLINK
            // reads that link — readlinkat implicitly treats "" as AT_EMPTY_PATH
            // for such an fd (readlinkat(2) since 2.6.39; readlinkat01 case 6).
            // Rewrite to the fd's recorded symlink path so the readlink below runs.
            let path = if path.is_empty() {
                let dfd = (dirfd as i32) as i64 as u64 as i32;
                match this.lookup_recorded_fd_open_path(dfd).filter(|p| {
                    this.fd_is_o_path(dfd)
                        && matches!(this.layered_lstat(p), Ok(md) if md.kind == RootFsEntryKind::Symlink)
                }) {
                    Some(p) => p,
                    // A plain empty readlink (AT_FDCWD / non-symlink fd) is ENOENT
                    // on modern Linux (readlink03), not the EINVAL a lookup raises.
                    None => return Ok(DispatchOutcome::errno(LINUX_ENOENT)),
                }
            } else {
                this.resolve_at_path(dirfd, &path)?
            };

            // A PEER's `/proc/<pid>/ns/<type>`: the context-free resolver in the
            // Vfs asks the host process table, which cannot see a Linux process
            // that is a thread of this carrier. Guarded on the path shape
            // because assembling the proc context is expensive.
            let peer_ns_target = if path.starts_with("/proc/") && path.contains("/ns/") {
                match this.synthetic_proc_context(cx.kernel) {
                    Ok(proc_ctx) => {
                        crate::vfs::proc::proc_ns_link_target_with_context(&path, &proc_ctx)
                    }
                    Err(busy) => return Ok(busy.into_owner_wait()),
                }
            } else {
                None
            };
            let visible_self = proc_visible_self(cx.kernel);
            let target = if let Some(t) = peer_ns_target {
                t
            } else if let Some(kind) = proc_self_magic_link(&path, visible_self) {
                match kind {
                    // /proc/self/exe is the REAL running binary. If the entrypoint
                    // was a symlink (e.g. /usr/bin/readlink -> /bin/busybox), resolve
                    // the chain like Docker/Linux do; a non-symlink path is returned
                    // unchanged, and a resolution failure falls back to the raw path.
                    "exe" => {
                        let proc = this.proc.lock();
                        proc.current_executable
                            .as_ref()
                            .map(|current| current.display_path())
                            .unwrap_or_else(|| proc.executable_path.clone())
                    }
                    // /proc/self/cwd → the guest working dir; /proc/self/root → the
                    // guest root. Both come from the captured Kernel FsContext.
                    "cwd" => this.cwd(),
                    _ => "/".to_string(),
                }
            } else if let Some(t) = this.proc_self_fd_tty_link(&path) {
                // /proc/this/fd/{0,1,2} → /dev/pts/N when the guest's stdio is the
                // `carrick run -t` controlling pty. This is what glibc `ttyname(3)`
                // reads, so `tty(1)` and tty-name lookups resolve.
                t
            } else if let Some(t) = proc_self_fd_number(&path, visible_self).and_then(|n| {
                this.open_file(n).and_then(|f| {
                    f.description
                        .retained_current_executable()
                        .map(|current| current.display_path())
                })
            }) {
                t
            } else if let Some(t) = proc_self_fd_number(&path, visible_self).and_then(|n| {
                this.lookup_recorded_fd_open_path(n).or_else(|| {
                    this.open_file(n)
                        .and_then(|f| crate::kernel::FileDescription::inspect(&f.description).and_then(|g| g.open_path().map(str::to_owned)))
                })
            }) {
                // /proc/self/fd/N → the path fd N was opened at. Rosetta readlinks
                // its main-binary fd this way to recover the binary's path.
                t
            } else if let Some(t) = proc_self_fd_number(&path, visible_self).and_then(|n| {
                this.open_file(n).and_then(|f| {
                    if f.description
                        .concrete_backing::<crate::dispatch::ioring::IoUringBacking>()
                        .is_some()
                    {
                        Some("anon_inode:[io_uring]".to_string())
                    } else {
                        crate::kernel::FileDescription::inspect(&f.description).and_then(|g| g.readlink_target())
                    }
                })
            }) {
                // /proc/self/fd/N for an fd with NO backing path (pipe/socket/
                // eventfd/…) → the synthetic pipe:[ino]/socket:[ino]/anon_inode:[…]
                // target Linux shows, so fd-introspection and 'are we piped?'
                // checks see a real target instead of an empty string.
                t
            } else {
                match this.readlink_path_target(&path, None) {
                    Ok(target) => target,
                    Err(errno) => return Ok(DispatchOutcome::errno(errno)),
                }
            };

            // `target` is in the VFS layer's reversible escape form; decode it
            // back to the opaque link-target BYTES so readlink hands the guest
            // exactly what was stored (an undecodable target round-trips).
            let decoded = carrick_vfs::pathcodec::decode_to_bytes(&target);
            let written = decoded.len().min(buffer_size);
            cx.memory.write_bytes(buffer, &decoded[..written])?;
            Ok(DispatchOutcome::returned_len_or_errno(written))
        }

        fn mknodat(this, cx, dirfd: u64, pathname: GuestPtr, mode: u64, dev: u64) {
            let pathname = pathname.0;
            let mode = mode as u32;
            let path = read_guest_c_string(&*cx.memory, pathname)?;
            if path.is_empty() {
                return Ok(DispatchOutcome::errno(LINUX_ENOENT));
            }
            let resolved = this.resolve_at_path(dirfd, &path)?;
            if this.is_synthetic_virtual_path(cx.kernel, &resolved)? {
                return Ok(DispatchOutcome::errno(LINUX_EEXIST));
            }
            // Existence check must consult the layered view (overlay/disk
            // first, then rootfs) — a rootfs-direct lookup would miss a file
            // the guest already created in the overlay and wrongly report
            // EROFS instead of EEXIST. Mirrors the linkat EEXIST check.
            if this.layered_metadata(&resolved).is_ok() {
                return Ok(DispatchOutcome::errno(LINUX_EEXIST));
            }
            // mknod(2) does NOT create intermediate directories: a missing
            // parent is ENOENT (LTP mknod06). An intermediate path component
            // that is a non-directory already surfaced as ENOTDIR from
            // resolve_at_path above. Mirrors the open(O_CREAT) parent check.
            //
            // Follow a contained symlink-to-dir parent leaf exactly like Linux:
            // `mkfifo /link/f` where `/link -> /realdir` must land the node at
            // /realdir/f. We resolve the PARENT through canonicalize_following
            // (LINUX_ELOOP-bounded; the one-level leaf-of-parent case is what
            // the probe and LTP require) and rebuild the materialisation path
            // from the resolved parent + the final component. This (a) makes
            // the path_is_directory check see the followed directory instead of
            // misclassifying the symlink as a File → spurious ENOENT, and (b)
            // hands the backend a symlink-FREE path so its cap-std confinement
            // never has to follow an absolute in-rootfs symlink (which cap-std
            // refuses as a sandbox escape).
            let mut materialize_path = resolved.clone();
            if let Some(parent) = Path::new(&resolved).parent() {
                let parent_str = display_rootfs_path(parent);
                if !parent_str.is_empty() && parent_str != "/" {
                    let resolved_parent = this
                        .canonicalize_following(&parent_str)
                        .unwrap_or_else(|_| parent_str.clone());
                    if !this.path_is_directory(&resolved_parent) {
                        return Ok(DispatchOutcome::errno(LINUX_ENOENT));
                    }
                    if resolved_parent != parent_str
                        && let Some(name) = Path::new(&resolved).file_name()
                    {
                        materialize_path =
                            display_rootfs_path(&Path::new(&resolved_parent).join(name));
                    }
                }
            }
            // Linux mknod(2) type dispatch. A zero type field means S_IFREG.
            // An ambiguous/invalid type (e.g. S_IFMT, multiple type bits) is
            // EINVAL (LTP mknod09); a valid device/socket type carrick can't
            // back on the cap-std scratch is EPERM (the unprivileged-mknod
            // errno); FIFO and regular files are materialised below.
            let type_bits = mode & LINUX_S_IFMT;
            match type_bits {
                // FIFO: create a real named pipe on the host backend
                // (mkfifoat). Opened later as a non-blocking HostPipe so a
                // writer-less open can't wedge the dispatcher. The
                // MemoryBackend can't back a real pipe → Unsupported → EPERM.
                t if t == LINUX_S_IFIFO => {
                    // mknod(2) applies the umask to the permission bits (the
                    // suid/sgid/sticky bits are NOT masked).
                    let umask = this.cred_snapshot().umask & 0o777;
                    let fifo_mode = (mode & 0o7777) & !umask;
                    return Ok(
                        match this
                            .fs
                            .rootfs_vfs
                            .create_fifo(&materialize_path, fifo_mode)
                        {
                            Ok(()) => {
                                this.stamp_new_node_owner(&materialize_path, fifo_mode);
                                this.dnotify_child(cx.kernel, &materialize_path, LinuxDnotifyMask::CREATE);
                                DispatchOutcome::Returned { value: 0 }
                            }
                            Err(carrick_vfs::fs_backend::BackendError::Unsupported) => {
                                DispatchOutcome::errno(LINUX_EPERM)
                            }
                            Err(_) => DispatchOutcome::errno(LINUX_EROFS),
                        },
                    );
                }
                // Character/block device nodes: macOS/cap-std can't mknod a real
                // device as a non-root process, so materialise a MARKER regular
                // file tagged with the device xattrs (full mode + raw dev_t,
                // fork-coherent on the scratch). The stat reconstruction reads
                // them back and reports S_IFCHR/S_IFBLK with the right st_rdev.
                // mknod(2) applies the umask to the permission bits only; the
                // type bits are preserved. The MemoryBackend has no host inode to
                // tag → Unsupported → EPERM (unprivileged-mknod errno).
                t if t == LINUX_S_IFCHR || t == LINUX_S_IFBLK => {
                    let umask = this.cred_snapshot().umask & 0o777;
                    let full_mode = t | ((mode & 0o7777) & !umask);
                    return Ok(
                        match this
                            .fs
                            .rootfs_vfs
                            .create_device(&materialize_path, full_mode, dev)
                        {
                            Ok(()) => {
                                this.stamp_new_node_owner(&materialize_path, full_mode);
                                this.dnotify_child(cx.kernel, &materialize_path, LinuxDnotifyMask::CREATE);
                                DispatchOutcome::Returned { value: 0 }
                            }
                            Err(carrick_vfs::fs_backend::BackendError::Unsupported) => {
                                DispatchOutcome::errno(LINUX_EPERM)
                            }
                            Err(_) => DispatchOutcome::errno(LINUX_EROFS),
                        },
                    );
                }
                // AF_UNIX socket node via mknod is bind(2) territory (out of
                // scope here); report EPERM as before.
                // mknod(S_IFSOCK) creates a socket INODE (a filesystem node,
                // distinct from a bound AF_UNIX socket). Reuse the socket-node
                // marker the bind path uses — stat then reports it as S_IFSOCK
                // via RootFsEntryKind::Socket, so no device-override is needed.
                // (A later bind(2) to this path is EADDRINUSE, matching Linux.)
                t if t == LINUX_S_IFSOCK => {
                    let umask = this.cred_snapshot().umask & 0o777;
                    let sock_mode = (mode & 0o7777) & !umask;
                    return Ok(
                        match this
                            .fs
                            .rootfs_vfs
                            .create_socket(&materialize_path, sock_mode)
                        {
                            Ok(()) => {
                                this.stamp_new_node_owner(&materialize_path, sock_mode);
                                this.dnotify_child(cx.kernel, &materialize_path, LinuxDnotifyMask::CREATE);
                                DispatchOutcome::Returned { value: 0 }
                            }
                            Err(carrick_vfs::fs_backend::BackendError::Unsupported) => {
                                DispatchOutcome::errno(LINUX_EPERM)
                            }
                            Err(_) => DispatchOutcome::errno(LINUX_EROFS),
                        },
                    );
                }
                // Regular file (0 or S_IFREG): materialised below.
                0 => {}
                t if t == LINUX_S_IFREG => {}
                // Anything else (S_IFMT, S_IFDIR, multiple type bits) is an
                // invalid mknod type → EINVAL.
                _ => return Ok(DispatchOutcome::errno(LINUX_EINVAL)),
            }
            // Create an empty regular file in the writable backend (cap-std).
            // MemoryBackend's create_file works in-memory too. After this the
            // path exists in the layered view.
            match this.fs.rootfs_vfs.create_file(&materialize_path) {
                Ok(()) => {
                    if mode & 0o7777 != 0 {
                        let _ = this
                            .fs
                            .rootfs_vfs
                            .set_mode(&materialize_path, mode & 0o7777);
                    }
                    this.stamp_new_node_owner(&materialize_path, mode & 0o7777);
                    this.dnotify_child(cx.kernel, &materialize_path, LinuxDnotifyMask::CREATE);
                    Ok(DispatchOutcome::Returned { value: 0 })
                }
                Err(carrick_vfs::fs_backend::BackendError::Unsupported) => Ok(DispatchOutcome::errno(LINUX_EROFS)),
                Err(_) => Ok(DispatchOutcome::errno(LINUX_EROFS)),
            }
        }

        fn mkdirat(this, cx, dirfd: u64, pathname: GuestPtr, mode: u64) {
            let path = read_guest_c_string(&*cx.memory, pathname.0)?;
            this.mkdir_path(Some(cx.kernel), dirfd, &path, mode)
        }

        fn linkat(this, cx, olddirfd: u64, oldpath: GuestPtr, newdirfd: u64, newpath: GuestPtr, flags: u64) {
            let oldpath = oldpath.0;
            let newpath = newpath.0;
            // linkat accepts AT_SYMLINK_FOLLOW + AT_EMPTY_PATH (NOT
            // AT_SYMLINK_NOFOLLOW — that is a *at-stat/chmod flag); reject any
            // other bit with EINVAL, before path faults. (audit M4; probe linkatflag)
            if flags & !(LINUX_AT_SYMLINK_FOLLOW | LINUX_AT_EMPTY_PATH) != 0 {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            }
            let old = read_guest_c_string(&*cx.memory, oldpath)?;
            let new_path = read_guest_c_string(&*cx.memory, newpath)?;
            this.link_paths(Some(cx.kernel), olddirfd, &old, newdirfd, &new_path, flags)
        }
    }

    pub(in crate::dispatch) fn link_paths(
        &self,
        context: Option<&crate::kernel::KernelContext>,
        olddirfd: u64,
        old: &str,
        newdirfd: u64,
        new_path: &str,
        flags: u64,
    ) -> Result<DispatchOutcome, DispatchError> {
        let this = self;
        if flags & !(LINUX_AT_SYMLINK_FOLLOW | LINUX_AT_EMPTY_PATH) != 0 {
            return Ok(DispatchOutcome::errno(LINUX_EINVAL));
        }
        if new_path.is_empty() {
            return Ok(DispatchOutcome::errno(LINUX_ENOENT));
        }
        if old.is_empty() && flags & LINUX_AT_EMPTY_PATH == 0 {
            return Ok(DispatchOutcome::errno(LINUX_ENOENT));
        }
        if old.is_empty() && context.is_none() {
            return Ok(DispatchOutcome::errno(LINUX_ENOSYS));
        }
        // O_TMPFILE / memfd materialization candidate. The source can name an
        // ANONYMOUS inode (an O_TMPFILE/memfd fd with no directory entry) two
        // ways:
        //   - linkat(AT_FDCWD, "/proc/self/fd/<n>", ..., AT_SYMLINK_FOLLOW)
        //     — the magic symlink FOLLOWED to the unnamed inode (open14,
        //     openat03). AT_SYMLINK_FOLLOW must be set, else linkat would
        //     hard-link the symlink itself.
        //   - linkat(fd, "", ..., AT_EMPTY_PATH) — link the fd's inode
        //     directly.
        // Resolved here BEFORE the ordinary source-existence check, because
        // the anon inode has no namespace path that check would find.
        let anon_fd_candidate = if old.is_empty() {
            Some(olddirfd as i32)
        } else if flags & LINUX_AT_SYMLINK_FOLLOW != 0 {
            context.and_then(|context| proc_self_fd_number(old, proc_visible_self(context)))
        } else {
            None
        };
        // Ordinary rootfs names are checked under their parent reservation.
        // Retain those capabilities through DAC, the host link, and cache
        // publication instead of doing dispatcher preflight path walks.
        if anon_fd_candidate.is_none() && !old.is_empty() {
            let source = this.resolve_at_path(olddirfd, old)?;
            if let Ok(target) = this.resolve_at_path(newdirfd, new_path) {
                if this.mutation_path_needs_task(context, &source)
                    || this.mutation_path_needs_task(context, &target)
                {
                    return Ok(DispatchOutcome::errno(LINUX_ENOSYS));
                }
                if flags & LINUX_AT_SYMLINK_FOLLOW == 0
                    && this.fs.vfs_mounts.resolve(&source).is_none()
                    && this.fs.vfs_mounts.resolve(&target).is_none()
                    && !this.is_task_synthetic_path(context, &source)?
                    && !this.is_task_synthetic_path(context, &target)?
                {
                    let result =
                        this.fs
                            .rootfs_vfs
                            .link_with_parent_check(&source, &target, |parent| {
                                this.may_write_admitted_parent(parent)
                            });
                    return Ok(match result {
                        Ok(()) => {
                            this.mutation_dnotify_child(context, &target, LinuxDnotifyMask::CREATE);
                            crate::el1_inotify::invalidate_name_cache_all();
                            DispatchOutcome::Returned { value: 0 }
                        }
                        Err(errno) => DispatchOutcome::errno(errno),
                    });
                }
            }
        }
        let mut source_kind = None;
        let resolved_old = if old.is_empty() {
            if !this.fd_is_valid(olddirfd as i32) {
                return Ok(DispatchOutcome::errno(LINUX_EBADF));
            }
            None
        } else {
            let resolved = this.resolve_at_path(olddirfd, old)?;
            if this.mutation_path_needs_task(context, &resolved) {
                return Ok(DispatchOutcome::errno(LINUX_ENOSYS));
            }
            carrick_observability::probes::fs_op("path-role", "dispatcher-source", 0);
            let source_metadata = this.layered_metadata(&resolved).ok();
            source_kind = source_metadata.as_ref().map(|metadata| metadata.kind);
            let exists = this.is_task_synthetic_path(context, &resolved)?
                        || source_metadata.is_some()
                        || this.fs.vfs_mounts.resolve(&resolved).is_some_and(|m| m.vfs.lookup(&m.full_path).is_ok())
                        // An anon fd's magic symlink has no layered metadata; its
                        // existence is the live fd, validated below in the
                        // materialize branch.
                        || anon_fd_candidate
                            .is_some_and(|n| this.fd_table_contains(n) || is_stdio_fd(n));
            if !exists {
                return Ok(DispatchOutcome::errno(LINUX_ENOENT));
            }
            let resolved = if flags & LINUX_AT_SYMLINK_FOLLOW != 0 && anon_fd_candidate.is_none() {
                source_kind = None;
                this.canonicalize_following(&resolved)?
            } else {
                resolved
            };
            Some(resolved)
        };
        let resolved_new = this.resolve_at_path(newdirfd, new_path)?;
        if this.mutation_path_needs_task(context, &resolved_new)
            || resolved_old
                .as_deref()
                .is_some_and(|old| this.mutation_path_needs_task(context, old))
        {
            return Ok(DispatchOutcome::errno(LINUX_ENOSYS));
        }
        carrick_observability::probes::fs_op("path-role", "dispatcher-target", 0);
        if this.is_task_synthetic_path(context, &resolved_new)?
            || this.layered_metadata(&resolved_new).is_ok()
        {
            return Ok(DispatchOutcome::errno(LINUX_EEXIST));
        }
        // The new-path's parent directory must exist, be a directory, and be
        // writable by the caller — creating a hard link writes an entry into
        // it (link04: a missing parent component -> ENOENT, a non-directory
        // component -> ENOTDIR, an unwritable parent under a dropped euid ->
        // EACCES). VFS-mount targets own their own checks below.
        if this.fs.vfs_mounts.resolve(&resolved_new).is_none() {
            let new_parent = std::path::Path::new(&resolved_new)
                .parent()
                .map(|p| {
                    let s = p.to_string_lossy().into_owned();
                    if s.is_empty() { "/".to_string() } else { s }
                })
                .unwrap_or_else(|| "/".to_string());
            carrick_observability::probes::fs_op("path-role", "permission-parent", 0);
            match this.layered_metadata(&new_parent) {
                Err(_) => return Ok(DispatchOutcome::errno(LINUX_ENOENT)),
                Ok(md) if md.kind != RootFsEntryKind::Directory => {
                    return Ok(DispatchOutcome::errno(LINUX_ENOTDIR));
                }
                Ok(_) => {}
            }
            if let Some(errno) = this.may_write(&new_parent) {
                return Ok(DispatchOutcome::errno(errno));
            }
        }
        // Linux gives the unnamed inode a name in place (same inode); carrick
        // has no shared-inode primitive for the overlay, so it materializes a
        // fresh entry from the fd's live bytes + creation mode. The O_TMPFILE
        // tests only stat size + mode, so a content+mode copy is
        // observationally exact. `materialize_anon_fd_to` returns None when
        // the fd is NOT an anon file (a real /proc/self/fd/<n> to a named
        // file), so the ordinary hard-link path below still handles those.
        if let Some(n) = anon_fd_candidate
            && let Some(result) = this.materialize_anon_fd_to(n, &resolved_new)
        {
            return Ok(match result {
                Ok(()) => {
                    this.mutation_dnotify_child(context, &resolved_new, LinuxDnotifyMask::CREATE);
                    crate::el1_inotify::invalidate_name_cache_all();
                    DispatchOutcome::Returned { value: 0 }
                }
                Err(errno) => DispatchOutcome::errno(errno),
            });
        }
        // Create a real hard link in the writable backend (cap-std
        // hard_link). dpkg link()s e.g. /var/lib/dpkg/status -> status-old.
        // AT_EMPTY_PATH (link by fd) isn't supported. MemoryBackend can't
        // hard-link an in-memory file, so it falls back to a content copy.
        let Some(src) = resolved_old else {
            return Ok(DispatchOutcome::errno(LINUX_EROFS));
        };
        // Hard-linking a DIRECTORY is forbidden: Linux's vfs_link returns
        // EPERM for S_ISDIR (only a privileged FS-specific path could, which
        // carrick never offers). Check before the overlay hard_link, which
        // would otherwise surface EROFS (linkat01 case 21 links ".").
        if matches!(
            source_kind.or_else(|| this.layered_metadata(&src).ok().map(|md| md.kind)),
            Some(RootFsEntryKind::Directory)
        ) {
            return Ok(DispatchOutcome::errno(LINUX_EPERM));
        }
        let msrc = this.fs.vfs_mounts.resolve(&src);
        let mnew = this.fs.vfs_mounts.resolve(&resolved_new);
        match (msrc, mnew) {
            (Some(msrc), Some(mnew)) => {
                if msrc.point != mnew.point {
                    return Ok(DispatchOutcome::errno(crate::linux_abi::LINUX_EXDEV));
                }
                return Ok(match mnew.vfs.link(&msrc.full_path, &mnew.full_path) {
                    Ok(()) => {
                        this.mutation_dnotify_child(
                            context,
                            &resolved_new,
                            LinuxDnotifyMask::CREATE,
                        );
                        crate::el1_inotify::invalidate_name_cache_all();
                        DispatchOutcome::Returned { value: 0 }
                    }
                    Err(errno) => DispatchOutcome::errno(errno),
                });
            }
            (Some(_), None) | (None, Some(_)) => {
                return Ok(DispatchOutcome::errno(crate::linux_abi::LINUX_EXDEV));
            }
            (None, None) => {
                if this.is_task_synthetic_path(context, &src)? {
                    return Ok(DispatchOutcome::errno(crate::linux_abi::LINUX_EXDEV));
                }
            }
        }
        match this.fs.rootfs_vfs.link(&src, &resolved_new) {
            Ok(()) => {
                this.mutation_dnotify_child(context, &resolved_new, LinuxDnotifyMask::CREATE);
                crate::el1_inotify::invalidate_name_cache_all();
                Ok(DispatchOutcome::Returned { value: 0 })
            }
            Err(errno) => Ok(DispatchOutcome::errno(errno)),
        }
    }

    define_syscall! {
        fn symlinkat(this, cx, target: GuestPtr, newdirfd: u64, linkpath: GuestPtr) {
            let target = target.0;
            let linkpath = linkpath.0;
            let target_path = read_guest_c_string(&*cx.memory, target)?;
            if target_path.is_empty() {
                return Ok(DispatchOutcome::errno(LINUX_ENOENT));
            }
            let link = read_guest_c_string(&*cx.memory, linkpath)?;
            this.symlink_path(Some(cx.kernel), &target_path, newdirfd, &link)
        }
    }

    pub(in crate::dispatch) fn symlink_path(
        &self,
        context: Option<&crate::kernel::KernelContext>,
        target_path: &str,
        newdirfd: u64,
        link: &str,
    ) -> Result<DispatchOutcome, DispatchError> {
        let this = self;
        if target_path.is_empty() {
            return Ok(DispatchOutcome::errno(LINUX_ENOENT));
        }
        if link.is_empty() {
            return Ok(DispatchOutcome::errno(LINUX_ENOENT));
        }
        let resolved_link = this.resolve_at_path(newdirfd, link)?;
        if this.mutation_path_needs_task(context, &resolved_link) {
            return Ok(DispatchOutcome::errno(LINUX_ENOSYS));
        }
        if this.is_task_synthetic_path(context, &resolved_link)? {
            return Ok(DispatchOutcome::errno(LINUX_EEXIST));
        }
        // If the link path already exists (anywhere in the layered
        // view), report EEXIST. Otherwise the overlay can't create
        // symlinks today, so we return EROFS.
        if this.layered_metadata(&resolved_link).is_ok() {
            return Ok(DispatchOutcome::errno(LINUX_EEXIST));
        }
        if let Some(m) = this.fs.vfs_mounts.resolve(&resolved_link) {
            return match m.vfs.symlink(target_path, &m.full_path) {
                Ok(()) => {
                    this.mutation_dnotify_child(context, &resolved_link, LinuxDnotifyMask::CREATE);
                    crate::el1_inotify::invalidate_name_cache_all();
                    Ok(DispatchOutcome::Returned { value: 0 })
                }
                Err(errno) => Ok(DispatchOutcome::errno(errno)),
            };
        }
        // DAC: creating the symlink entry needs write+search on the parent
        // directory (symlink03 case 1 → EACCES). Root bypasses.
        if let Some(parent) = Path::new(&resolved_link).parent()
            && !this.guest_can_modify_dir(&display_rootfs_path(parent))
        {
            return Ok(DispatchOutcome::errno(LINUX_EACCES));
        }
        // Create a real symlink in the writable backend (cap-std). The
        // target is stored verbatim, matching symlinkat(2). MemoryBackend
        // returns Unsupported → EROFS.
        match this.fs.rootfs_vfs.symlink(target_path, &resolved_link) {
            Ok(()) => {
                this.mutation_dnotify_child(context, &resolved_link, LinuxDnotifyMask::CREATE);
                crate::el1_inotify::invalidate_name_cache_all();
                Ok(DispatchOutcome::Returned { value: 0 })
            }
            Err(errno) => Ok(DispatchOutcome::errno(errno)),
        }
    }

    define_syscall! {
        fn renameat(this, cx, olddirfd: u64, oldpath: GuestPtr, newdirfd: u64, newpath: GuestPtr) {
            let old = read_guest_c_string(&*cx.memory, oldpath.0)?;
            let new = read_guest_c_string(&*cx.memory, newpath.0)?;
            this.rename_paths(
                Some(cx.kernel),
                RenameAtRequest {
                    olddirfd,
                    oldpath: &old,
                    newdirfd,
                    newpath: &new,
                    flags: 0,
                    target_tid: Some(cx.tid()),
                },
            )
        }

        fn renameat2(this, cx, olddirfd: u64, oldpath: GuestPtr, newdirfd: u64, newpath: GuestPtr, flags: u64) {
            let Some(rf) = LinuxRenameat2Flags::from_bits(flags) else {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            };
            if rf.contains(LinuxRenameat2Flags::EXCHANGE)
                && (rf.contains(LinuxRenameat2Flags::NOREPLACE)
                    || rf.contains(LinuxRenameat2Flags::WHITEOUT))
            {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            }
            if rf.contains(LinuxRenameat2Flags::WHITEOUT) {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            }
            let old = read_guest_c_string(&*cx.memory, oldpath.0)?;
            let new = read_guest_c_string(&*cx.memory, newpath.0)?;
            this.rename_paths(
                Some(cx.kernel),
                RenameAtRequest {
                    olddirfd,
                    oldpath: &old,
                    newdirfd,
                    newpath: &new,
                    flags,
                    target_tid: Some(cx.tid()),
                },
            )
        }

        fn unlinkat(this, cx, dirfd: u64, pathname: GuestPtr, flags: u64) {
            let Some(at_flags) = carrick_abi::LinuxAtFlags::from_bits(flags) else {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            };
            if at_flags.bits() & !LINUX_AT_REMOVEDIR != 0 {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            }
            let path = read_guest_c_string(&*cx.memory, pathname.0)?;
            this.unlink_path(
                Some(cx.kernel), dirfd, &path,
                at_flags.contains(carrick_abi::LinuxAtFlags::REMOVEDIR),
            )
        }
    }

    pub(in crate::dispatch) fn unlink_path(
        &self,
        context: Option<&crate::kernel::KernelContext>,
        dirfd: u64,
        path: &str,
        remove_dir: bool,
    ) -> Result<DispatchOutcome, DispatchError> {
        let this = self;
        if path.is_empty() {
            return Ok(DispatchOutcome::errno(LINUX_ENOENT));
        }
        let ends_with_dot = path == "."
            || path.ends_with("/.")
            || path.trim_end_matches('/').ends_with("/.")
            || path.trim_end_matches('/') == "."
            || path == ".."
            || path.ends_with("/..")
            || path.trim_end_matches('/').ends_with("/..")
            || path.trim_end_matches('/') == "..";
        let had_trailing_slash = path.len() > 1 && path.ends_with('/');
        let resolved = this.resolve_at_path(dirfd, path)?;
        if this.mutation_path_needs_task(context, &resolved) {
            return Ok(DispatchOutcome::errno(LINUX_ENOSYS));
        }
        if ends_with_dot {
            let followed = this
                .canonicalize_following(&resolved)
                .unwrap_or_else(|_| resolved.clone());
            match this.layered_metadata(&followed) {
                Ok(md) => {
                    if md.kind != RootFsEntryKind::Directory {
                        return Ok(DispatchOutcome::errno(LINUX_ENOTDIR));
                    } else if remove_dir {
                        return Ok(DispatchOutcome::errno(LINUX_EINVAL));
                    } else {
                        return Ok(DispatchOutcome::errno(LINUX_EISDIR));
                    }
                }
                Err(_) => return Ok(DispatchOutcome::errno(LINUX_ENOENT)),
            }
        }
        if had_trailing_slash {
            if let Ok(lmd) = this.layered_lstat(&resolved) {
                if lmd.kind == RootFsEntryKind::Symlink {
                    return Ok(DispatchOutcome::errno(LINUX_ENOTDIR));
                }
            }
            if let Ok(md) = this.layered_metadata(&resolved) {
                if md.kind != RootFsEntryKind::Directory {
                    return Ok(DispatchOutcome::errno(LINUX_ENOTDIR));
                } else if !remove_dir {
                    return Ok(DispatchOutcome::errno(LINUX_EISDIR));
                }
            }
        }
        // Synthetic /proc /sys paths can't be unlinked.
        if this.is_task_synthetic_path(context, &resolved)? {
            return Ok(DispatchOutcome::errno(LINUX_EROFS));
        }
        use carrick_vfs::Vfs as _;
        // DAC: removing an entry needs write+search on the parent dir
        // (unlink08: 0555 lacks write, 0666 lacks search — both → EACCES).
        // A sticky parent (S_ISVTX) additionally requires owning the entry
        // or the dir (rmdir03 case 2 → EPERM). Only when the target exists
        // (a missing one is ENOENT) and on the rootfs path (not the
        // carrick-internal bind-mount IPC paths).
        if !this.guest_dac_root_bypass()
            && this.fs.vfs_mounts.resolve(&resolved).is_none()
            && this.layered_metadata(&resolved).is_ok()
            && let Some(parent) = Path::new(&resolved).parent()
        {
            let parent_str = display_rootfs_path(parent);
            if !this.guest_can_modify_dir(&parent_str) {
                return Ok(DispatchOutcome::errno(LINUX_EACCES));
            }
            if !this.guest_sticky_delete_ok(&parent_str, &resolved) {
                return Ok(DispatchOutcome::errno(LINUX_EPERM));
            }
        }
        // Route through bind mounts (e.g. /dev/shm → host-tmp) so a file
        // CREATED via the openat mount path can also be unlinkat'd. The
        // open path resolves mounts first then falls through to rootfs;
        // unlinkat must mirror that or LTP's SAFE_UNLINK(shm_path) — which
        // creates the IPC region then immediately unlinks it (the mapping
        // outlives the name) — fails ENOENT and TBROKs setup_ipc.
        // An OVERRIDABLE single-file injection (/etc/services, /etc/resolv.conf)
        // is just a default the guest may replace: unlinking it must DETACH
        // the injection rather than EROFS from the read-only synthetic mount
        // (kaniko's image-unpack unlinks /etc/services to lay down the base
        // image's copy). Record the override so the path falls through to the
        // overlay everywhere thereafter; the injection isn't a real overlay
        // file, so "unlink" just means stop injecting. If the overlay DOES
        // happen to carry the path, also run the normal overlay delete.
        // Learn the target's inode identity BEFORE it goes away so the
        // removal also drops the inode record every other hard link of it
        // shares (`legacyfs`: unlink of the second name must lower the
        // first name's nlink). One `fstatat` on a cache miss.
        let _ = this.fs.rootfs_vfs.dentry_stat(&resolved, false);
        let unlinked_executable = this.executable_object_id_for_unlink(&resolved);
        if let Some(m) = this.fs.vfs_mounts.resolve(&resolved)
            && m.vfs.overridable()
        {
            this.fs.vfs_mounts.override_path(&resolved);
            let overlay_result = if remove_dir {
                this.fs.rootfs_vfs.rmdir(&resolved)
            } else {
                this.fs.rootfs_vfs.unlink(&resolved)
            };
            // A missing overlay file is expected (the injection had no real
            // backing) — that's still a successful detach. Only a non-ENOENT
            // error from a real overlay file should surface.
            return match overlay_result {
                Ok(()) | Err(LINUX_ENOENT) => {
                    if let Some(object_id) = unlinked_executable {
                        this.notify_executable_unlink(object_id, &resolved);
                    }
                    Ok(DispatchOutcome::Returned { value: 0 })
                }
                Err(errno) => Ok(DispatchOutcome::errno(errno)),
            };
        }
        // Capture the target kind and (for a file) its pre-delete link count
        // BEFORE the delete, only when something is watching (the lookups are
        // otherwise wasted work). The link count distinguishes "a link was
        // removed but the inode survives" (IN_ATTRIB only) from "the last link
        // is gone, the file is removed" (IN_ATTRIB → IN_DELETE_SELF →
        // IN_IGNORED) — see inotify04 and inotify(7).
        let watching = !this.fs.inotify_registry.is_empty();
        let unlinked_is_dir = if watching {
            this.inotify_path_kind(&resolved).unwrap_or(remove_dir)
        } else {
            false
        };
        // nlink only matters for the file (non-dir) self-watch sequence.
        let nlink_before = if watching && !unlinked_is_dir {
            this.path_stat_record_for(context, dirfd, path, 0)
                .map(|r| r.nlink)
                .unwrap_or(1)
        } else {
            0
        };
        let result = if let Some(m) = this.fs.vfs_mounts.resolve(&resolved) {
            if remove_dir {
                m.vfs.rmdir(&m.full_path)
            } else {
                m.vfs.unlink(&m.full_path)
            }
        } else if remove_dir {
            this.fs.rootfs_vfs.rmdir(&resolved)
        } else {
            this.fs.rootfs_vfs.unlink(&resolved)
        };
        match result {
            Ok(()) => {
                if let Some(object_id) = unlinked_executable {
                    this.notify_executable_unlink(object_id, &resolved);
                }
                // inotify: IN_DELETE (name) to a watch on the parent dir.
                this.inotify_child(&resolved, carrick_abi::LINUX_IN_DELETE, unlinked_is_dir);
                this.mutation_dnotify_child(context, &resolved, LinuxDnotifyMask::DELETE);
                // To a watch ON the entry itself:
                // - A directory (rmdir) has no link-count subtlety:
                //   IN_DELETE_SELF → IN_IGNORED.
                // - A file whose link count just dropped to 0 (the last link):
                //   IN_ATTRIB (link count changed) → IN_DELETE_SELF → IN_IGNORED.
                // - A file with surviving hardlinks (link count was > 1): the
                //   inode lives on, so only IN_ATTRIB — no self-delete/ignore.
                if unlinked_is_dir {
                    this.inotify_self(&resolved, carrick_abi::LINUX_IN_DELETE_SELF);
                    this.inotify_self(&resolved, carrick_abi::LINUX_IN_IGNORED);
                    this.fs.inotify_registry.unregister_path(&resolved);
                } else {
                    // The unlinked name changes the inode's link count → IN_ATTRIB.
                    this.inotify_self(&resolved, carrick_abi::LINUX_IN_ATTRIB);
                    if nlink_before <= 1 {
                        // Last link gone: the watched object is destroyed.
                        this.inotify_self(&resolved, carrick_abi::LINUX_IN_DELETE_SELF);
                        this.inotify_self(&resolved, carrick_abi::LINUX_IN_IGNORED);
                        this.fs.inotify_registry.unregister_path(&resolved);
                    }
                }
                crate::el1_inotify::invalidate_name_cache_all();
                Ok(DispatchOutcome::Returned { value: 0 })
            }
            Err(errno) => Ok(DispatchOutcome::errno(errno)),
        }
    }
}

impl super::super::FsView<'_> {
    pub(in crate::dispatch) fn readlink_trailing_slash(
        &self,
        dirfd: carrick_fd_core::Fd,
        path: &str,
    ) -> Result<(), LinuxErrno> {
        if path.len() <= 1 || !path.ends_with('/') {
            return Ok(());
        }
        let resolved = self.resolve_at_path(dirfd.0 as u64, path)?;
        let canonical = self.canonicalize_following(&resolved).unwrap_or(resolved);
        let md = self.layered_metadata(&canonical)?;
        Err(if md.kind == RootFsEntryKind::Directory {
            LINUX_EINVAL
        } else {
            LINUX_ENOTDIR
        })
    }

    /// Shared readlink lookup; the native scope may name only its own MM's
    /// executable. It must never consult the host-served root's ProcState.
    pub(in crate::dispatch) fn readlink_path_target(
        &self,
        path: &str,
        visible_self: Option<u32>,
    ) -> Result<String, LinuxErrno> {
        if super::super::resources::in_native_fs_scope() {
            if proc_self_magic_link(path, visible_self) == Some("exe") {
                return super::super::resources::native_executable()
                    .map(|executable| executable.display_path())
                    .ok_or(LINUX_ENOSYS);
            }
            if path == "/proc"
                || path.starts_with("/proc/")
                || path == "/dev/fd"
                || path.starts_with("/dev/fd/")
            {
                return Err(LINUX_ENOSYS);
            }
        }
        if let Some(m) = self.fs.vfs_mounts.resolve(path) {
            m.vfs
                .readlink(&m.full_path)
                .map(|p| p.to_string_lossy().into_owned())
        } else if let Ok(target) = self.fs.rootfs_vfs.dentry_readlink(path) {
            Ok(target)
        } else if let Some(target) = self.fs.rootfs_vfs.overlay.read_link(path) {
            Ok(target)
        } else {
            use carrick_vfs::Vfs as _;
            self.fs
                .rootfs_vfs
                .readlink(path)
                .map(|p| p.to_string_lossy().into_owned())
        }
    }
}
