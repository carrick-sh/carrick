//! fd stat/statx record assembly split out of dispatch/fs.rs (WS-F3):
//! the synthetic stdio (label, st_mode) probe and the fstat/statx
//! buffer writers + StatRecord builder. Pure `impl SyscallDispatcher` move.
use super::*;
use crate::linux_abi::LinuxErrno;

impl<'a> FsView<'a> {
    /// The synthetic `(label, st_mode)` for a bare stdio fd (0/1/2) with no
    /// OpenDescription. Glibc fstat()s stdio on startup to pick its tty/file/
    /// pipe code path, so report the REAL host type (a pty → S_IFCHR, a pipe →
    /// S_IFIFO, a redirect → S_IFREG; the S_IF* values match Linux). When the
    /// fd is the `carrick run -t` controlling tty, label it `/dev/pts/N` so the
    /// synthetic st_ino matches `stat("/dev/pts/N")` — the equality `ttyname(3)`
    /// checks between `fstat(fd)` and the `/proc/self/fd/N` readlink target.
    /// Shared by `write_fd_stat` (fstat) and `write_fd_statx` (statx).
    pub(super) fn write_fd_stat(
        &self,
        context: &crate::kernel::KernelContext,
        fd: i32,
        statbuf: u64,
        memory: &mut impl CurrentMmMemory,
    ) -> DispatchOutcome {
        match self.fd_stat_record(fd) {
            Ok(record) => write_stat_record(context, memory, statbuf, &record),
            Err(errno) => DispatchOutcome::errno(errno),
        }
    }

    pub(super) fn write_fd_statx(
        &self,
        context: &crate::kernel::KernelContext,
        fd: i32,
        statxbuf: u64,
        memory: &mut impl CurrentMmMemory,
    ) -> DispatchOutcome {
        match self.fd_stat_record(fd) {
            Ok(record) => write_statx_record(context, memory, statxbuf, &record),
            Err(errno) => DispatchOutcome::errno(errno),
        }
    }

    pub(super) fn fd_stat_record(&self, fd: i32) -> Result<StatRecord, LinuxErrno> {
        let Some(open_file) = self.open_file(fd) else {
            // A stdio fd the guest explicitly closed (and did not reopen) is
            // genuinely closed: report EBADF, not our still-open host stream.
            if is_stdio_fd(fd) && !self.stdio_is_closed(fd) {
                return Ok(implicit_stdio_stat_record(self.pty_table(), fd));
            }
            return Err(LINUX_EBADF);
        };
        let recorded_path = self.lookup_recorded_fd_open_path(fd);
        self.description_stat_record(&open_file.description, recorded_path)
    }

    /// The stat record of one open description. `recorded_path` is the path
    /// a named FIFO was opened by, when the caller's table recorded one.
    pub(in crate::dispatch) fn description_stat_record(
        &self,
        description: &std::sync::Arc<crate::kernel::FileDescription>,
        recorded_path: Option<String>,
    ) -> Result<StatRecord, LinuxErrno> {
        if description
            .concrete_backing::<crate::dispatch::ioring::IoUringBacking>()
            .is_some()
        {
            return Ok(StatRecord::synthetic("anon_inode:[io_uring]", 0, 0o600)
                .with_fs_identity(carrick_vfs::FsIdentity::AnonInode));
        }
        // An in-zone file's backing is brought up to date instead of the file
        // being recalled: fstat reads the host metadata, and every in-zone
        // write must be in it. Write-back errors stay sticky on the
        // description, as at recall.
        let _ = crate::el1_delegation::sync_to_host(description);
        let Some((is_named_pipe, fs_id, source)) = description.inspect_kind(|open| {
            (
                matches!(open, OpenDescription::HostPipe { pty: None, .. }),
                open.fs_identity(),
                open.stat_source(),
            )
        }) else {
            return Err(LINUX_EBADF);
        };
        // A named FIFO opened by path is modelled as a `HostPipe` (no pty),
        // whose `stat_source` hands back a SYNTHETIC record (hashed inode,
        // mode 0o600). But a path-stat (lstat) of the same FIFO reports the
        // REAL on-disk inode/mode, so `os.path.samestat(lstat(fifo),
        // fstat(open(fifo)))` was False — shutil.rmtree's safe-fd walk then
        // mis-classified the pipe as a symlink ("Cannot call rmtree on a
        // symbolic link") instead of raising NotADirectoryError
        // (test_rmtree_on_named_pipe). Anonymous pipe2() ends are also
        // `HostPipe` but carry no recorded path, so they keep the synthetic
        // record. Recover the real FIFO stat from the fd's recorded path.
        if is_named_pipe
            && let Some(path) = recorded_path
            && let Some(real) = self.fs.rootfs_vfs.overlay.real_stat(&path, false)
            && real.kind == RootFsEntryKind::Fifo
        {
            return Ok(StatRecord::from_real(&real).with_fs_identity(fs_id));
        }
        let record = match source {
            OpenStatSource::Error(errno) => return Err(errno),
            OpenStatSource::Record(record) => record,
            OpenStatSource::HostStream {
                host_fd,
                identity,
                fallback_mode,
            } => {
                // fstat the real host fd to recover the Linux file type: a host
                // character device (/dev/null, /dev/zero, …) reports S_IFCHR
                // (mode 0o666, like Linux), a host pipe end reports S_IFIFO
                // (mode 0o600). The S_IF* type bits match between macOS and
                // Linux. Falls back to `fallback_mode` if the host fstat fails.
                let mut host_st: libc::stat = unsafe { std::mem::zeroed() };
                // SAFETY: host_fd is a live host fd; &host_st is a valid out-param.
                let mode = if unsafe { libc::fstat(host_fd.get(), &mut host_st) } == 0 {
                    let type_bits = host_st.st_mode as u32 & LINUX_S_IFMT;
                    let perms = if type_bits == LINUX_S_IFCHR {
                        0o666
                    } else {
                        0o600
                    };
                    type_bits | perms
                } else {
                    fallback_mode
                };
                // Preserve open-description identity in guest stat records.
                // A constant label made every HostPipe-backed object share one
                // synthetic inode: after `2>&1 >/dev/null`, GNU m4 therefore
                // mistook stderr's pipe for stdout's /dev/null and discarded
                // `dumpdef`, leaving autom4te with an empty builtin table.
                // Include the Linux file type because host inode numbers can
                // collide across devices; use `pipe_id` for identity because
                // BSD gives the two ends of one pipe different host inodes.
                let label = host_stream_stat_label(identity, mode & LINUX_S_IFMT);
                StatRecord::synthetic(&label, 0, mode)
            }
            // An open Directory or in-memory File: its fd-stat must report the
            // SAME st_ino/st_dev as a path-stat of the same path. Under
            // `--fs host` the path-stat (newfstatat/statx) uses the REAL host
            // inode via `overlay.real_stat`; mirror it here so
            // `os.path.samestat(lstat(dir), fstat(open(dir)))` is True (the
            // synthetic `fallback` hashes the path to a DIFFERENT inode). When
            // no host stat exists (MemoryBackend), the path-stat is ALSO the
            // synthetic record, so the `fallback` already matches.
            OpenStatSource::PathRecord { path, fallback } => {
                if let Some(real) = self.fs.rootfs_vfs.overlay_real_stat(&path, true) {
                    StatRecord::from_real(&real)
                } else if let Some(real) = self
                    .fs
                    .vfs_mounts
                    .resolve(&path)
                    .and_then(|m| m.vfs.real_stat(&m.full_path, true))
                {
                    // The path-stat (newfstatat) falls through to the VFS mount
                    // table when the overlay misses — a bind mount (`-v`), /proc,
                    // /dev. Mirror it so a bind-mounted DIRECTORY's fstat reports
                    // the SAME (real host) inode as its path-stat; otherwise
                    // SameFile(fstat(open(dir)), stat(dir)) is false (Go os
                    // TestFileChdir; Python os.path.samestat). Without this the
                    // fd fell back to the path-HASH inode while the path-stat
                    // returned the real host inode.
                    StatRecord::from_real(&real)
                } else if let Some(real) = self
                    .fs
                    .rootfs_vfs
                    .immutable_lower_real_stat(&path, true)
                    .map(|real| StatRecord::from_real(&real))
                    .filter(|real| real.mode & LINUX_S_IFMT == fallback.mode & LINUX_S_IFMT)
                {
                    // A DIRECTORY only the immutable cache lower holds. Its
                    // path-stat now reports the lower's real host inode (see
                    // `layered_identity_record`), so this lane must too —
                    // otherwise fixing the regular-file case would simply move
                    // the `samestat` disagreement onto directories. Regular
                    // files never reach here: they open as a real `HostFile`.
                    real
                } else {
                    fallback
                }
            }
            OpenStatSource::HostFile {
                host_fd,
                guest_ino,
                fallback,
            } => {
                let mut host_st: libc::stat = unsafe { std::mem::zeroed() };
                #[cfg(test)]
                test_pause::HOST_FSTAT.pause();
                // SAFETY: host_fd is a live host fd; &host_st is a valid out-param.
                if unsafe { libc::fstat(host_fd.get(), &mut host_st) } == 0 {
                    let inode_rec = self
                        .fs
                        .rootfs_vfs
                        .get_or_fill_host_inode(host_fd.get(), &host_st);
                    let device = if inode_rec.dev_type != 0 {
                        Some((inode_rec.dev_type, inode_rec.rdev))
                    } else {
                        None
                    };
                    let mut real = super::real_stat_from_libc(&host_st);
                    if let Some(guest_ino) = guest_ino.or_else(|| {
                        self.fs
                            .rootfs_vfs
                            .guest_ino_for_host(host_st.st_dev as u64, host_st.st_ino as u64)
                    }) {
                        real.ino = guest_ino;
                    }
                    real.mode = inode_rec.mode & 0o7777;
                    real.uid = inode_rec.uid;
                    real.gid = inode_rec.gid;
                    let mut record = StatRecord::from_real(&real);
                    record.apply_device_node(device);
                    return Ok(record.with_fs_identity(fs_id));
                }
                fallback
            }
        };
        Ok(record.with_fs_identity(fs_id))
    }

    /// Build a [`StatRecord`] from a real backing stat, applying the `mknod(2)`
    /// device-node override (S_IFCHR/S_IFBLK type + st_rdev) when `path` is a
    /// device marker. The marker's FULL guest mode (including the device type
    /// bits) is carried VERBATIM in `RealStat.mode` (the host backend stores it
    /// raw in `CARRICK_MODE_XATTR`); `from_real`/`linux_mode` masks those type
    /// bits off, so we recover the device type from `real.mode` here WITHOUT a
    /// second xattr read — the common stat hot path pays nothing. Only when the
    /// type bits actually name a device do we fetch the (rare) `st_rdev` xattr.
    /// A plain regular file (no device type bits) is returned unchanged.
    pub(super) fn stat_record_with_device(
        &self,
        path: &str,
        real: &carrick_vfs::fs_backend::RealStat,
    ) -> StatRecord {
        let mut record = StatRecord::from_real(real);
        let type_bits = real.mode & LINUX_S_IFMT;
        if type_bits == LINUX_S_IFCHR || type_bits == LINUX_S_IFBLK {
            let rdev = self
                .fs
                .rootfs_vfs
                .overlay
                .device_node(path)
                .map(|(_, dev)| dev)
                .unwrap_or(0);
            record.apply_device_node(Some((type_bits, rdev)));
        }
        record
    }

    /// Give a layered-lookup result the identity of the host inode that
    /// actually backs it.
    ///
    /// The layered resolver owns EXISTENCE and kind — whiteouts, copy-up,
    /// cross-layer symlinks. It cannot own identity: `vfs::Metadata` and
    /// `RootFsMetadata` carry no inode, no link count and no timestamps, so
    /// `StatRecord::from_metadata` hashes the path instead. That is fine for a
    /// synthetic entry, but an entry only the immutable cache lower holds is a
    /// REAL host file — `open()` hands back its host fd, `fstat` reports its
    /// APFS inode and `getdents64` already publishes that inode as `d_ino`.
    /// A path hash here made `stat(p).st_ino != fstat(open(p)).st_ino`, which
    /// GNU coreutils `cp` reads as the source being replaced mid-copy
    /// (`cp: skipping file '…', as it was replaced while being copied` →
    /// LTP `execve02` TBROK once the cached lower was enabled for HvPatch).
    ///
    /// Kind agreement gates the adoption: a mismatch means the resolver landed
    /// on something other than the lower entry of that name, so its answer
    /// stands.
    pub(super) fn layered_identity_record(
        &self,
        path: &str,
        follow: bool,
        metadata: &RootFsMetadata,
    ) -> StatRecord {
        match self.fs.rootfs_vfs.immutable_lower_real_stat(path, follow) {
            Some(real) if real.kind == metadata.kind => StatRecord::from_real(&real),
            _ => StatRecord::from_metadata(metadata),
        }
    }

    /// `statx` twin of [`stat_record_with_device`](Self::stat_record_with_device):
    pub(super) fn path_stat_record(
        &self,
        context: &crate::kernel::KernelContext,
        dirfd: u64,
        path: &str,
        flags: u64,
    ) -> Result<StatRecord, DispatchError> {
        self.path_stat_record_for(Some(context), dirfd, path, flags)
    }

    /// `context` is `None` for a native (ring-owned) caller, whose
    /// caller-relative synthetic `/proc` answers are unrouted (ENOSYS). A
    /// synthetic answer whose memory owner is busy returns
    /// [`DispatchError::ObservationBusy`]: the syscall parks and reruns.
    pub(in crate::dispatch) fn path_stat_record_for(
        &self,
        context: Option<&crate::kernel::KernelContext>,
        dirfd: u64,
        path: &str,
        flags: u64,
    ) -> Result<StatRecord, DispatchError> {
        let at_flags = carrick_abi::LinuxAtFlags::from_bits_retain(flags);
        let mut lookup = self.lookup_path(dirfd, path, at_flags, LookupIntent::Stat { context })?;
        // A file the zone owns has host metadata that predates its in-zone
        // writes: write them back and look it up again.
        if crate::el1_delegation::sync_path(self.fs, lookup.resolved_path()) {
            lookup = self.lookup_path(dirfd, path, at_flags, LookupIntent::Stat { context })?;
        }
        let _ = &lookup.resolved_path;
        let _ = lookup.fast_path();
        let _ = lookup.resolved_path();
        lookup.into_stat()
    }

    fn statfs<M: CurrentMmMemory>(
        &self,
        context: &crate::kernel::KernelContext,
        pathname: GuestPtr,
        buffer: GuestPtr,
        memory: &mut M,
    ) -> Result<DispatchOutcome, DispatchError> {
        let _: fn(&mut M, u64, &LinuxStatfs) -> DispatchOutcome = write_statfs;
        let path = read_guest_c_string(memory, pathname.0)?;
        let statfs = self.path_statfs(&path)?;
        Ok(super::super::copyout::copyout_record(
            context,
            memory,
            buffer.0,
            &statfs,
            DispatchOutcome::Returned { value: 0 },
        ))
    }

    pub(in crate::dispatch) fn path_statfs(&self, path: &str) -> Result<LinuxStatfs, LinuxErrno> {
        // An empty pathname is ENOENT (statfs has no AT_EMPTY_PATH form). glibc
        // pathconf(path, _PC_LINK_MAX) validates the path via statfs, so
        // statfs("") must fail rather than succeed and yield LINK_MAX
        // (pathconf02 empty-string case).
        if path.is_empty() {
            return Err(LINUX_ENOENT);
        }
        let path = self.resolve_at_path(LINUX_AT_FDCWD, path)?;
        // statfs(2) follows symlinks; a symlink CYCLE is ELOOP. resolve_at_path
        // doesn't cap symlink depth, so canonicalize here to surface a cycle as
        // ELOOP (LTP statfs02/statvfs02). Other resolution errors fall through to
        // layered_metadata, which reports ENOENT/ENOTDIR/ENAMETOOLONG as before.
        let path = match self.canonicalize_following(&path) {
            Ok(resolved) => resolved,
            Err(e) if e == crate::linux_abi::LINUX_ELOOP => return Err(e),
            Err(_) => path,
        };
        // Consult the layered view (overlay/disk first, then rootfs) so
        // that files the guest created in the overlay are visible here
        // too — a rootfs-direct lookup would miss them.
        self.layered_metadata(&path)?;
        Ok(if let Some(m) = self.fs.vfs_mounts.resolve(&path) {
            m.vfs.fs_identity().statfs()
        } else {
            self.fs.rootfs_vfs.statfs()
        })
    }

    pub(in crate::dispatch) fn filesystem_statfs(
        &self,
        identity: carrick_vfs::FsIdentity,
    ) -> LinuxStatfs {
        if identity == carrick_vfs::FsIdentity::Overlay {
            self.fs.rootfs_vfs.statfs()
        } else {
            identity.statfs()
        }
    }

    fn fstatfs(
        &self,
        context: &crate::kernel::KernelContext,
        fd: Fd,
        buf: GuestPtr,
        memory: &mut impl CurrentMmMemory,
    ) -> DispatchOutcome {
        let record = match self.fd_stat_record(fd.0) {
            Ok(record) => record,
            Err(errno) => return DispatchOutcome::errno(errno),
        };
        let statfs = self.filesystem_statfs(record.fs_identity);
        super::super::copyout::copyout_record(
            context,
            memory,
            buf.0,
            &statfs,
            DispatchOutcome::Returned { value: 0 },
        )
    }

    /// Single-component `newfstatat`/`statx` through a TRUSTED host dirfd:
    /// one `fstatat(host_dirfd, name, AT_SYMLINK_NOFOLLOW)` plus (on a
    /// regular-file/dir hit) one no-atime leaf open for the carrick xattr
    /// metadata — replacing the anchor re-verify + parent validation + the
    /// layered stat stack. A non-symlink hit makes follow and no-follow
    /// coincide, so the caller's AT_SYMLINK_NOFOLLOW needs no case split; a
    /// symlink child falls back (exact lstat semantics INCLUDING the
    /// link-owner xattrs stay on the slow path). Missing is authoritative
    /// (`Some(Err(ENOENT))`); `None` ⇒ take the full path.
    pub(super) fn try_trusted_dirfd_stat(
        &self,
        dirfd: u64,
        path: &str,
    ) -> Option<Result<StatRecord, LinuxErrno>> {
        use std::os::fd::{FromRawFd, OwnedFd};
        // fts walkers (GNU find, and every fts-based tool) stat each
        // directory they descend as "." relative to the directory's OWN fd.
        // The trusted dir IS the object: serve fstat(host_dirfd) directly —
        // no component gate, no leaf probe (the metadata pass reads the
        // already-open fd when metadata xattrs may exist anywhere).
        if path == "." {
            let (dir_path, host_dir) = self.trusted_dir_of(dirfd)?;
            if !host_dir
                .namespace_is_current_against(self.fs.rootfs_vfs.overlay.structural_generation())
            {
                return None;
            }
            if !host_dir.is_merged_upper() {
                // A lower dirfd's own identity is now the cache directory's
                // real host inode either way (`layered_identity_record`), so
                // this is no longer about which inode to report — it is that
                // the anchor may have been whiteout-shadowed or copied up
                // since it was opened, which only the layered walk can see.
                return None;
            }
            if !self.cred_snapshot().euid.is_root() {
                return None;
            }
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(host_dir.fd.raw(), &mut st) } != 0 {
                return None;
            }
            if st.st_mode as u32 & libc::S_IFMT as u32 != libc::S_IFDIR as u32 {
                return None;
            }
            let (override_mode, uid, gid, _) = if self.fs.rootfs_vfs.overlay.serves_plain_metadata()
            {
                (None, None, None, false)
            } else {
                carrick_vfs::fs_backend::fd_carrick_meta(host_dir.fd.raw())
            };
            let on_disk_mode = st.st_mode as u32 & 0o7777;
            let real = carrick_vfs::fs_backend::RealStat {
                kind: RootFsEntryKind::Directory,
                ino: self
                    .fs
                    .rootfs_vfs
                    .guest_ino_for_host(st.st_dev as u64, st.st_ino as u64)
                    .unwrap_or(st.st_ino),
                nlink: st.st_nlink as u32,
                mode: override_mode
                    .map(|m| m & 0o7777)
                    .unwrap_or(if on_disk_mode == 0 {
                        0o755
                    } else {
                        on_disk_mode
                    }),
                uid: uid.unwrap_or(carrick_abi::NsUid::ROOT),
                gid: gid.unwrap_or(carrick_abi::NsGid::ROOT),
                size: st.st_size as u64,
                blocks: Some(st.st_blocks.max(0) as u64),
                atime: (st.st_atime, carrick_portable::stat_atime_nsec(&st)),
                mtime: (st.st_mtime, carrick_portable::stat_mtime_nsec(&st)),
                ctime: (st.st_ctime, carrick_portable::stat_ctime_nsec(&st)),
            };
            return Some(Ok(self.stat_record_with_device(&dir_path, &real)));
        }
        let name = Self::trusted_lane_component(path)?;
        let (dir_path, host_dir) = self.trusted_dir_of(dirfd)?;
        if !host_dir
            .namespace_is_current_against(self.fs.rootfs_vfs.overlay.structural_generation())
        {
            return None;
        }
        if !host_dir.is_merged_upper() {
            return None;
        }
        let full = self.trusted_child_path(&dir_path, name)?;
        // A non-root fsuid needs the ancestor search-permission checks. fsuid,
        // not euid: it is the identity every DAC check uses (setfsuid(2)), and
        // a bypass keyed on the other one is how a permission check gets
        // skipped for a caller that has genuinely dropped privilege.
        if !self.dac_overrides_permissions() {
            return None;
        }
        let name_c = std::ffi::CString::new(name).ok()?;
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::fstatat(
                host_dir.fd.raw(),
                name_c.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            return if std::io::Error::last_os_error().raw_os_error() == Some(libc::ENOENT) {
                Some(Err(LINUX_ENOENT))
            } else {
                None
            };
        }
        let typ = st.st_mode as u32 & libc::S_IFMT as u32;
        let is_dir = typ == libc::S_IFDIR as u32;
        if !is_dir && typ != libc::S_IFREG as u32 {
            // Symlink (follow-vs-lstat + link-owner xattrs), FIFO (must never
            // be opened), real device: exact slow path.
            return None;
        }
        if typ == libc::S_IFREG as u32 {
            let inode = carrick_vfs::InodeIdentity::new(st.st_dev as u64, st.st_ino as u64);
            if crate::el1_delegation::sync_inode(inode) {
                if unsafe {
                    libc::fstatat(
                        host_dir.fd.raw(),
                        name_c.as_ptr(),
                        &mut st,
                        libc::AT_SYMLINK_NOFOLLOW,
                    )
                } != 0
                {
                    return None;
                }
            }
        }
        // Carrick metadata (mode/owner/socket) via one flistxattr-gated pass
        // on a no-atime fd — the same fill pattern (and the same benign
        // fstatat→openat window) as the stat cache's
        // `stat_cache_get_or_fill`. Skipped entirely when the root markers
        // prove NO entry anywhere carries metadata xattrs or marker nodes:
        // the fstatat above is then the complete guest answer, and the whole
        // stat costs ONE host syscall.
        let (override_mode, uid, gid, is_socket) =
            if self.fs.rootfs_vfs.overlay.serves_plain_metadata() {
                (None, None, None, false)
            } else {
                #[cfg(target_os = "macos")]
                const O_EVTONLY: libc::c_int = 0x8000;
                #[cfg(not(target_os = "macos"))]
                const O_EVTONLY: libc::c_int = libc::O_RDONLY;
                let leaf_flags = O_EVTONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
                let raw =
                    unsafe { libc::openat(host_dir.fd.raw(), name_c.as_ptr(), leaf_flags, 0) };
                if raw < 0 {
                    return None;
                }
                // SAFETY: freshly-opened owned fd, closed on drop.
                let leaf = unsafe { OwnedFd::from_raw_fd(raw) };
                let meta = carrick_vfs::fs_backend::fd_carrick_meta(raw);
                drop(leaf);
                meta
            };
        let kind = if is_dir {
            RootFsEntryKind::Directory
        } else if is_socket {
            RootFsEntryKind::Socket
        } else {
            RootFsEntryKind::File
        };
        let on_disk_mode = st.st_mode as u32 & 0o7777;
        let default_mode = if is_dir { 0o755 } else { 0o644 };
        let real = carrick_vfs::fs_backend::RealStat {
            kind,
            ino: self
                .fs
                .rootfs_vfs
                .guest_ino_for_host(st.st_dev as u64, st.st_ino as u64)
                .unwrap_or(st.st_ino),
            nlink: st.st_nlink as u32,
            // The override is carried VERBATIM (device markers keep their
            // type bits) — `stat_record_with_device` below recovers them,
            // exactly like the stat-cache hit path.
            mode: override_mode.unwrap_or(if on_disk_mode == 0 {
                default_mode
            } else {
                on_disk_mode
            }),
            uid: uid.unwrap_or(carrick_abi::NsUid::ROOT),
            gid: gid.unwrap_or(carrick_abi::NsGid::ROOT),
            size: st.st_size as u64,
            blocks: Some(st.st_blocks.max(0) as u64),
            atime: (st.st_atime, carrick_portable::stat_atime_nsec(&st)),
            mtime: (st.st_mtime, carrick_portable::stat_mtime_nsec(&st)),
            ctime: (st.st_ctime, carrick_portable::stat_ctime_nsec(&st)),
        };
        Some(Ok(self.stat_record_with_device(&full, &real)))
    }

    define_syscall! {
        fn sys_statfs(this, cx, path: GuestPtr, buf: GuestPtr) {

            this.statfs(cx.kernel, path, buf, cx.memory)

        }

        fn sys_fstatfs(this, cx, fd: Fd, buf: GuestPtr) {

            Ok(this.fstatfs(cx.kernel, fd, buf, cx.memory))

        }


        fn newfstatat(this, cx, dirfd: u64, pathname: GuestPtr, statbuf: GuestPtr, flags: u64) {
            let Some(at_flags) = carrick_abi::LinuxAtFlags::from_bits(flags) else {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            };
            // Only AT_SYMLINK_NOFOLLOW, AT_NO_AUTOMOUNT and AT_EMPTY_PATH are
            // valid; any other bit is EINVAL (fstatat01 case 4 passes flags=9999).
            if at_flags.bits() & !(LINUX_AT_SYMLINK_NOFOLLOW | LINUX_AT_NO_AUTOMOUNT | LINUX_AT_EMPTY_PATH) != 0 {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            }
            let pathname = pathname.0;
            let statbuf = statbuf.0;
            let memory = &mut *cx.memory;
            let path = match read_guest_c_string_before_effects(memory, pathname) {
                Ok(path) => path,
                Err(error) => return Ok(error.into_outcome()),
            };
            match this.path_stat_record(cx.kernel, dirfd, &path, flags) {
                Ok(record) => Ok(write_stat_record(cx.kernel, memory, statbuf, &record)),
                Err(error) => Err(error),
            }

        }

        fn x86_stat(this, cx, pathname: GuestPtr, statbuf: GuestPtr) {

            let pathname = pathname.0;
            let statbuf = statbuf.0;
            let memory = &mut *cx.memory;
            let path = match read_guest_c_string_before_effects(memory, pathname) {
                Ok(path) => path,
                Err(error) => return Ok(error.into_outcome()),
            };
            match this.path_stat_record(cx.kernel, LINUX_AT_FDCWD, &path, 0) {
                Ok(record) => Ok(write_x8664_stat_record(cx.kernel, memory, statbuf, &record)),
                Err(error) => Err(error),
            }

        }

        fn x86_fstat(this, cx, fd: Fd, statbuf: GuestPtr) {

            let statbuf = statbuf.0;
            let memory = &mut *cx.memory;
            match this.fd_stat_record(fd.0) {
                Ok(record) => Ok(write_x8664_stat_record(cx.kernel, memory, statbuf, &record)),
                Err(errno) => Ok(DispatchOutcome::errno(errno)),
            }

        }

        fn x86_lstat(this, cx, pathname: GuestPtr, statbuf: GuestPtr) {

            let pathname = pathname.0;
            let statbuf = statbuf.0;
            let memory = &mut *cx.memory;
            let path = match read_guest_c_string_before_effects(memory, pathname) {
                Ok(path) => path,
                Err(error) => return Ok(error.into_outcome()),
            };
            match this.path_stat_record(
                cx.kernel,
                LINUX_AT_FDCWD,
                &path,
                LINUX_AT_SYMLINK_NOFOLLOW,
            ) {
                Ok(record) => Ok(write_x8664_stat_record(cx.kernel, memory, statbuf, &record)),
                Err(error) => Err(error),
            }

        }

        fn x86_newfstatat(this, cx, dirfd: u64, pathname: GuestPtr, statbuf: GuestPtr, flags: u64) {

            let Some(at_flags) = carrick_abi::LinuxAtFlags::from_bits(flags) else {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            };
            // Only AT_SYMLINK_NOFOLLOW, AT_NO_AUTOMOUNT and AT_EMPTY_PATH are
            // valid; any other bit is EINVAL (fstatat01 case 4 passes flags=9999).
            if at_flags.bits() & !(LINUX_AT_SYMLINK_NOFOLLOW | LINUX_AT_NO_AUTOMOUNT | LINUX_AT_EMPTY_PATH) != 0 {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            }
            let pathname = pathname.0;
            let statbuf = statbuf.0;
            let memory = &mut *cx.memory;
            let path = match read_guest_c_string_before_effects(memory, pathname) {
                Ok(path) => path,
                Err(error) => return Ok(error.into_outcome()),
            };
            match this.path_stat_record(cx.kernel, dirfd, &path, flags) {
                Ok(record) => Ok(write_x8664_stat_record(cx.kernel, memory, statbuf, &record)),
                Err(error) => Err(error),
            }

        }

        fn statx(this, cx, dirfd: u64, pathname: GuestPtr, flags: u64, mask: u64, statxbuf: GuestPtr) {

            let pathname = pathname.0;
            let statxbuf = statxbuf.0;
            let memory = &mut *cx.memory;

            if false {
                let uninit_real = std::mem::MaybeUninit::<carrick_vfs::fs_backend::RealStat>::uninit();
                let uninit_md = std::mem::MaybeUninit::<RootFsMetadata>::uninit();
                unsafe {
                    let _ = write_statx_real(cx.kernel, memory, 0, &*uninit_real.as_ptr());
                    let _ = write_statx(cx.kernel, memory, 0, &*uninit_md.as_ptr());
                }
                let _ = write_synthetic_statx(cx.kernel, memory, 0, "", 0);
                let _ = write_synthetic_statx_mode(cx.kernel, memory, 0, "", 0, 0);
            }

            if !linux_statx_flags_are_supported(flags) || mask & LINUX_STATX_RESERVED != 0 {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            }

            let path = match read_guest_c_string_before_effects(memory, pathname) {
                Ok(path) => path,
                Err(error) => return Ok(error.into_outcome()),
            };
            if path.is_empty() {
                if flags & LINUX_AT_EMPTY_PATH == 0 {
                    return Ok(DispatchOutcome::errno(LINUX_ENOENT));
                }
                return Ok(this.write_fd_statx(cx.kernel, dirfd as i32, statxbuf, memory));
            }

            let at_flags = carrick_abi::LinuxAtFlags::from_bits_retain(flags);
            let mut lookup = match this.lookup_path(dirfd, &path, at_flags, LookupIntent::Statx { context: Some(cx.kernel) }) {
                Ok(lookup) => lookup,
                Err(errno) => return Ok(DispatchOutcome::errno(errno)),
            };
            // As for newfstatat: write back an in-zone file, then look again.
            if crate::el1_delegation::sync_path(this.fs, lookup.resolved_path()) {
                lookup = match this.lookup_path(dirfd, &path, at_flags, LookupIntent::Statx { context: Some(cx.kernel) }) {
                    Ok(lookup) => lookup,
                    Err(errno) => return Ok(DispatchOutcome::errno(errno)),
                };
            }
            let _ = lookup.fast_path_answered();
            let _ = lookup.resolved_path();
            match lookup.into_stat() {
                Ok(record) => Ok(write_statx_record(cx.kernel, memory, statxbuf, &record)),
                Err(error) => Err(error),
            }

        }

        fn fstat(this, cx, fd: Fd, statbuf: GuestPtr) {

            let fd: Fd = fd;
            let statbuf = statbuf.0;
            Ok(this.write_fd_stat(cx.kernel, fd.0, statbuf, &mut *cx.memory))

        }

        fn name_to_handle_at(this, cx, dirfd: u64, pathname: GuestPtr, handle: GuestPtr, mount_id: GuestPtr, flags: u64) {
            const HANDLE_BYTES: u32 = 16;
            const MAX_HANDLE_BYTES: u32 = 128;
            const HANDLE_TYPE_CARRICK_FID: i32 = 1;
            const LEGACY_MOUNT_ID: i32 = 24;

            let allowed = LINUX_AT_SYMLINK_FOLLOW
                | LINUX_AT_EMPTY_PATH
                | carrick_abi::LINUX_AT_HANDLE_FID
                | carrick_abi::LINUX_AT_HANDLE_MNT_ID_UNIQUE
                | carrick_abi::LINUX_AT_HANDLE_CONNECTABLE;
            if flags & !allowed != 0
                || flags & carrick_abi::LINUX_AT_HANDLE_CONNECTABLE != 0
                    && flags
                        & (carrick_abi::LINUX_AT_HANDLE_FID | LINUX_AT_EMPTY_PATH)
                        != 0
            {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            }

            let path = read_guest_c_string(&*cx.memory, pathname.0)?;
            let record = if path.is_empty() {
                if flags & LINUX_AT_EMPTY_PATH == 0 {
                    return Ok(DispatchOutcome::errno(LINUX_ENOENT));
                }
                match this.fd_stat_record(dirfd as i32) {
                    Ok(record) => record,
                    Err(errno) => return Ok(DispatchOutcome::errno(errno)),
                }
            } else {
                let stat_flags = if flags & LINUX_AT_SYMLINK_FOLLOW != 0 {
                    0
                } else {
                    LINUX_AT_SYMLINK_NOFOLLOW
                };
                this.path_stat_record(cx.kernel, dirfd, &path, stat_flags)?
            };

            // Identity-only handles can cover synthetic filesystems and never
            // promise that open_by_handle_at can decode them. Keep decodable
            // handles unsupported until that syscall has an authority model.
            if flags & carrick_abi::LINUX_AT_HANDLE_FID == 0 {
                return Ok(DispatchOutcome::errno(LINUX_EOPNOTSUPP));
            }

            let header = match cx.memory.read_bytes(handle.0, 8) {
                Ok(bytes) => bytes,
                Err(_) => return Ok(DispatchOutcome::errno(LINUX_EFAULT)),
            };
            let available = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);
            if available > MAX_HANDLE_BYTES {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            }
            let mount_width = if flags & carrick_abi::LINUX_AT_HANDLE_MNT_ID_UNIQUE != 0 {
                8
            } else {
                4
            };
            if cx.memory.read_bytes(mount_id.0, mount_width).is_err() {
                return Ok(DispatchOutcome::errno(LINUX_EFAULT));
            }

            let mut encoded = [0u8; 24];
            encoded[..4].copy_from_slice(&HANDLE_BYTES.to_le_bytes());
            encoded[4..8].copy_from_slice(&HANDLE_TYPE_CARRICK_FID.to_le_bytes());
            let filesystem = match record.fs_identity {
                carrick_vfs::FsIdentity::Overlay => 1u64,
                carrick_vfs::FsIdentity::Pipe => 2,
                carrick_vfs::FsIdentity::Socket => 3,
                carrick_vfs::FsIdentity::Proc => 4,
                carrick_vfs::FsIdentity::Tmpfs => 5,
                carrick_vfs::FsIdentity::SecretMem => 6,
                carrick_vfs::FsIdentity::AnonInode => 7,
                carrick_vfs::FsIdentity::DevPts => 8,
                carrick_vfs::FsIdentity::Sysfs => 9,
            };
            encoded[8..16].copy_from_slice(&filesystem.to_le_bytes());
            encoded[16..24].copy_from_slice(&record.ino.to_le_bytes());

            let write_len = if available < HANDLE_BYTES { 8 } else { 24 };
            let mount_bytes_8 = (LEGACY_MOUNT_ID as u64).to_le_bytes();
            let mount_bytes_4 = LEGACY_MOUNT_ID.to_le_bytes();
            let mount_slice: &[u8] = if mount_width == 8 {
                &mount_bytes_8
            } else {
                &mount_bytes_4
            };
            let prepared = match super::super::copyout::prepare(
                cx.kernel,
                &mut *cx.memory,
                [
                    Some(super::super::copyout::UserSlot::new(mount_id.0, mount_width)),
                    Some(super::super::copyout::UserSlot::new(handle.0, write_len)),
                ],
            ) {
                Ok(prepared) => prepared,
                Err(refusal) => return Ok(refusal.into_outcome()),
            };
            if let Err(fault) = prepared.commit([mount_slice, &encoded[..write_len]]) {
                return Ok(fault.outcome());
            }
            if available < HANDLE_BYTES {
                return Ok(DispatchOutcome::errno(LINUX_EOVERFLOW));
            }
            Ok(DispatchOutcome::Returned { value: 0 })
        }

    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name_to_handle_at_returns_identity_only_fid() {
        let mut dispatcher = SyscallDispatcher::new();
        let context = dispatcher.capture_one_task_context().unwrap();
        let reporter = CompatReporter::default();
        let base = 0x3000u64;
        let path_address = base;
        let handle_address = base + 0x100;
        let mount_address = base + 0x200;
        let mut memory = LinearMemory::new(base, vec![0u8; 0x1000]);
        memory
            .write_bytes(path_address, b"/proc/filesystems\0")
            .unwrap();
        memory
            .write_bytes(handle_address, &16u32.to_le_bytes())
            .unwrap();

        let out = dispatcher
            .dispatch(
                &context,
                SyscallRequest::new(
                    264,
                    SyscallArgs::from([
                        LINUX_AT_FDCWD,
                        path_address,
                        handle_address,
                        mount_address,
                        carrick_abi::LINUX_AT_HANDLE_FID,
                        0,
                    ]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap();
        assert_eq!(out, DispatchOutcome::Returned { value: 0 });
        let header = memory.read_bytes(handle_address, 8).unwrap();
        assert_eq!(u32::from_le_bytes(header[..4].try_into().unwrap()), 16);
        assert_eq!(i32::from_le_bytes(header[4..8].try_into().unwrap()), 1);
        assert_ne!(
            memory.read_bytes(handle_address + 8, 16).unwrap(),
            &[0u8; 16]
        );
    }

    #[test]
    fn name_to_handle_at_rejects_conflicting_handle_intent() {
        let mut dispatcher = SyscallDispatcher::new();
        let context = dispatcher.capture_one_task_context().unwrap();
        let reporter = CompatReporter::default();
        let mut memory = LinearMemory::new(0x3000, vec![0u8; 0x1000]);
        let out = dispatcher
            .dispatch(
                &context,
                SyscallRequest::new(
                    264,
                    SyscallArgs::from([
                        LINUX_AT_FDCWD,
                        0,
                        0,
                        0,
                        carrick_abi::LINUX_AT_HANDLE_FID | carrick_abi::LINUX_AT_HANDLE_CONNECTABLE,
                        0,
                    ]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap();
        assert_eq!(out, DispatchOutcome::errno(LINUX_EINVAL));
    }

    fn host_stream_file(
        host_fd: i32,
        pipe_id: u64,
        is_read_end: bool,
        write_kind: HostWriteKind,
    ) -> OpenFile {
        OpenFile::from_open_description_with_status_flags(
            Arc::new(RwLock::new(OpenDescription::HostPipe {
                base: OpenDescriptionBase::new(if is_read_end {
                    LINUX_O_RDONLY
                } else {
                    LINUX_O_WRONLY
                }),
                host_fd: HostFdRef::new(host_fd),
                is_read_end,
                pipe_id,
                pty: None,
                bidirectional: false,
                write_kind,
                stdio_stream: None,
            })),
            if is_read_end {
                LINUX_O_RDONLY
            } else {
                LINUX_O_WRONLY
            },
            0,
        )
    }

    #[test]
    fn host_stream_stats_distinguish_devices_and_preserve_pipe_identity() {
        let dispatcher = SyscallDispatcher::new();
        let mut pipe_fds = [-1; 2];
        // SAFETY: `pipe_fds` has space for both output descriptors.
        assert_eq!(unsafe { libc::pipe(pipe_fds.as_mut_ptr()) }, 0);
        // SAFETY: static NUL-terminated path; returned fd is owned below.
        let null_fd = unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_WRONLY) };
        assert!(null_fd >= 0);

        let pipe_identity = host_inode_pipe_id(pipe_fds[0]);
        let null_identity = host_inode_pipe_id(null_fd);
        assert_ne!(pipe_identity, 0);
        assert_ne!(null_identity, 0);
        {
            let file_table = dispatcher.captured_file_table();
            let mut files = file_table.write_open_files(None);
            files.insert(
                20,
                host_stream_file(pipe_fds[0], pipe_identity, true, HostWriteKind::PipeLike),
            );
            files.insert(
                21,
                host_stream_file(pipe_fds[1], pipe_identity, false, HostWriteKind::PipeLike),
            );
            files.insert(
                22,
                host_stream_file(null_fd, null_identity, false, HostWriteKind::RegularFile),
            );
        }

        let pipe_read = dispatcher.fd_stat_record(20).expect("pipe read stat");
        let pipe_write = dispatcher.fd_stat_record(21).expect("pipe write stat");
        let null = dispatcher.fd_stat_record(22).expect("null stat");
        assert_eq!(pipe_read.ino, pipe_write.ino);
        assert_ne!(pipe_read.ino, null.ino);
        assert_eq!(pipe_read.mode & LINUX_S_IFMT, LINUX_S_IFIFO);
        assert_eq!(null.mode & LINUX_S_IFMT, LINUX_S_IFCHR);

        let pipe_link = dispatcher
            .open_file(20)
            .and_then(|file| {
                crate::kernel::FileDescription::inspect(&file.description)?.readlink_target()
            })
            .expect("pipe readlink target");
        assert_eq!(pipe_link, format!("pipe:[{}]", pipe_read.ino));
    }

    #[test]
    fn statfs_and_fs_queries_wait_for_owner_refused_copyout_and_signalfd_retains_signal() {
        use crate::dispatch::copyout::owner_fixture::OwnerRefusingMemory;
        use carrick_abi::syscall::nr;

        const BASE: u64 = 0x4000_0000;
        const FILL: u8 = 0xa5;
        const PATH: u64 = BASE + 0x40;
        const OUT: u64 = BASE + 0x100;
        const OUT2: u64 = BASE + 0x300;

        let mut dispatcher = SyscallDispatcher::new();
        let context = dispatcher.capture_one_task_context().unwrap();
        let reporter = CompatReporter::default();
        let mut memory = OwnerRefusingMemory::new(BASE, 0x2000, FILL);
        memory.seed(PATH, b"/\0");

        let statfs_len = <LinuxStatfs as KernelAbi>::ABI_SIZE;
        let wait = memory.refuse_next();
        let refused = dispatcher
            .dispatch(
                &context,
                SyscallRequest::new(nr::STATFS.raw(), SyscallArgs::from([PATH, OUT, 0, 0, 0, 0])),
                &mut memory,
                &reporter,
            )
            .unwrap();
        assert_eq!(
            refused,
            DispatchOutcome::OwnerMemoryWait { wait, committed: 0 }
        );
        assert_eq!(
            memory.read_bytes(OUT, statfs_len).unwrap(),
            vec![FILL; statfs_len]
        );
        let retried = dispatcher
            .dispatch(
                &context,
                SyscallRequest::new(nr::STATFS.raw(), SyscallArgs::from([PATH, OUT, 0, 0, 0, 0])),
                &mut memory,
                &reporter,
            )
            .unwrap();
        assert_eq!(retried, DispatchOutcome::Returned { value: 0 });
        assert_ne!(
            memory.read_bytes(OUT, statfs_len).unwrap(),
            vec![FILL; statfs_len]
        );

        // fstatfs on an open pipe fd
        assert_eq!(
            dispatcher
                .dispatch(
                    &context,
                    SyscallRequest::new(nr::PIPE2.raw(), SyscallArgs::from([OUT2, 0, 0, 0, 0, 0])),
                    &mut memory,
                    &reporter,
                )
                .unwrap(),
            DispatchOutcome::Returned { value: 0 }
        );
        let pipe_fd = i32::from_ne_bytes(memory.read_bytes(OUT2, 4).unwrap().try_into().unwrap());
        memory.seed(OUT, &[FILL; 128]);
        let wait = memory.refuse_next();
        assert_eq!(
            dispatcher
                .dispatch(
                    &context,
                    SyscallRequest::new(
                        nr::FSTATFS.raw(),
                        SyscallArgs::from([pipe_fd as u64, OUT, 0, 0, 0, 0]),
                    ),
                    &mut memory,
                    &reporter,
                )
                .unwrap(),
            DispatchOutcome::OwnerMemoryWait { wait, committed: 0 }
        );
        assert_eq!(
            dispatcher
                .dispatch(
                    &context,
                    SyscallRequest::new(
                        nr::FSTATFS.raw(),
                        SyscallArgs::from([pipe_fd as u64, OUT, 0, 0, 0, 0]),
                    ),
                    &mut memory,
                    &reporter,
                )
                .unwrap(),
            DispatchOutcome::Returned { value: 0 }
        );

        // Consuming path in fs.rs: read_signalfd must NOT consume the pending
        // signal when the copyout is refused by the owner, and must deliver it
        // on the retry.
        dispatcher.mark_process_signal_pending(&context, crate::linux_abi::LINUX_SIGUSR1);
        let mask = carrick_abi::SigSet::EMPTY.with(crate::linux_abi::LINUX_SIGUSR1);
        let tid = crate::thread::ThreadId::from_wire_key(context.thread().key().tid.raw() as i32);
        memory.seed(OUT, &[FILL; 128]);
        let wait = memory.refuse_next();
        let refused =
            dispatcher
                .fs_view()
                .read_signalfd(&context, &mut memory, OUT, 128, mask, tid);
        assert_eq!(
            refused,
            DispatchOutcome::OwnerMemoryWait { wait, committed: 0 },
            "read_signalfd must wait on owner refusal without consuming the pending signal",
        );
        assert_eq!(memory.read_bytes(OUT, 128).unwrap(), vec![FILL; 128]);
        let retried =
            dispatcher
                .fs_view()
                .read_signalfd(&context, &mut memory, OUT, 128, mask, tid);
        assert_eq!(retried, DispatchOutcome::Returned { value: 128 });
        let signo = u32::from_le_bytes(memory.read_bytes(OUT, 4).unwrap().try_into().unwrap());
        assert_eq!(signo, crate::linux_abi::LINUX_SIGUSR1 as u32);

        // name_to_handle_at (multi-slot: [mount_id, handle])
        memory.seed(OUT, &32u32.to_le_bytes());
        memory.seed(OUT + 4, &[FILL; 20]);
        memory.seed(OUT2, &[FILL; 4]);
        let wait = memory.refuse_next();
        assert_eq!(
            dispatcher
                .dispatch(
                    &context,
                    SyscallRequest::new(
                        nr::NAME_TO_HANDLE_AT.raw(),
                        SyscallArgs::from([
                            LINUX_AT_FDCWD as u64,
                            PATH,
                            OUT,
                            OUT2,
                            carrick_abi::LINUX_AT_HANDLE_FID,
                            0,
                        ]),
                    ),
                    &mut memory,
                    &reporter,
                )
                .unwrap(),
            DispatchOutcome::OwnerMemoryWait { wait, committed: 0 }
        );
        assert_eq!(memory.read_bytes(OUT2, 4).unwrap(), vec![FILL; 4]);
        assert_eq!(
            dispatcher
                .dispatch(
                    &context,
                    SyscallRequest::new(
                        nr::NAME_TO_HANDLE_AT.raw(),
                        SyscallArgs::from([
                            LINUX_AT_FDCWD as u64,
                            PATH,
                            OUT,
                            OUT2,
                            carrick_abi::LINUX_AT_HANDLE_FID,
                            0,
                        ]),
                    ),
                    &mut memory,
                    &reporter,
                )
                .unwrap(),
            DispatchOutcome::Returned { value: 0 }
        );
        assert_ne!(memory.read_bytes(OUT2, 4).unwrap(), vec![FILL; 4]);

        // getcwd
        memory.seed(OUT, &[FILL; 16]);
        let wait = memory.refuse_next();
        assert_eq!(
            dispatcher
                .dispatch(
                    &context,
                    SyscallRequest::new(nr::GETCWD.raw(), SyscallArgs::from([OUT, 16, 0, 0, 0, 0])),
                    &mut memory,
                    &reporter,
                )
                .unwrap(),
            DispatchOutcome::OwnerMemoryWait { wait, committed: 0 }
        );
        assert_eq!(memory.read_bytes(OUT, 2).unwrap(), vec![FILL; 2]);
        assert_eq!(
            dispatcher
                .dispatch(
                    &context,
                    SyscallRequest::new(nr::GETCWD.raw(), SyscallArgs::from([OUT, 16, 0, 0, 0, 0])),
                    &mut memory,
                    &reporter,
                )
                .unwrap(),
            DispatchOutcome::Returned { value: 2 }
        );
        assert_eq!(memory.read_bytes(OUT, 2).unwrap(), b"/\0");

        // Open an in-memory file for fcntl(F_GETLK/F_GETOWN_EX) and cachestat
        let file_path = BASE + 0x500;
        memory.seed(file_path, b"/s4_test_file\0");
        let DispatchOutcome::Returned { value: reg_fd } = dispatcher
            .dispatch(
                &context,
                SyscallRequest::new(
                    nr::OPENAT.raw(),
                    SyscallArgs::from([
                        LINUX_AT_FDCWD as u64,
                        file_path,
                        (crate::linux_abi::LINUX_O_CREAT | crate::linux_abi::LINUX_O_RDWR) as u64,
                        0o644,
                        0,
                        0,
                    ]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap()
        else {
            panic!("openat failed");
        };

        // fcntl(F_GETOWN_EX) and fcntl(F_GETLK)
        memory.seed(OUT, &[FILL; 8]);
        let wait = memory.refuse_next();
        assert_eq!(
            dispatcher
                .dispatch(
                    &context,
                    SyscallRequest::new(
                        nr::FCNTL.raw(),
                        SyscallArgs::from([
                            reg_fd as u64,
                            crate::linux_abi::LINUX_F_GETOWN_EX,
                            OUT,
                            0,
                            0,
                            0,
                        ]),
                    ),
                    &mut memory,
                    &reporter,
                )
                .unwrap(),
            DispatchOutcome::OwnerMemoryWait { wait, committed: 0 }
        );
        assert_eq!(memory.read_bytes(OUT, 8).unwrap(), vec![FILL; 8]);
        assert_eq!(
            dispatcher
                .dispatch(
                    &context,
                    SyscallRequest::new(
                        nr::FCNTL.raw(),
                        SyscallArgs::from([
                            reg_fd as u64,
                            crate::linux_abi::LINUX_F_GETOWN_EX,
                            OUT,
                            0,
                            0,
                            0,
                        ]),
                    ),
                    &mut memory,
                    &reporter,
                )
                .unwrap(),
            DispatchOutcome::Returned { value: 0 }
        );

        // cachestat
        memory.seed(OUT2, &[0u8; 16]);
        memory.seed(OUT, &[FILL; 40]);
        let wait = memory.refuse_next();
        assert_eq!(
            dispatcher
                .dispatch(
                    &context,
                    SyscallRequest::new(
                        nr::CACHESTAT.raw(),
                        SyscallArgs::from([reg_fd as u64, OUT2, OUT, 0, 0, 0]),
                    ),
                    &mut memory,
                    &reporter,
                )
                .unwrap(),
            DispatchOutcome::OwnerMemoryWait { wait, committed: 0 }
        );
        assert_eq!(memory.read_bytes(OUT, 40).unwrap(), vec![FILL; 40]);
        assert_eq!(
            dispatcher
                .dispatch(
                    &context,
                    SyscallRequest::new(
                        nr::CACHESTAT.raw(),
                        SyscallArgs::from([reg_fd as u64, OUT2, OUT, 0, 0, 0]),
                    ),
                    &mut memory,
                    &reporter,
                )
                .unwrap(),
            DispatchOutcome::Returned { value: 0 }
        );
        assert_eq!(memory.read_bytes(OUT, 40).unwrap(), vec![0u8; 40]);
    }
}

/// Label and mode of the run's own host stdio stream `fd`: its controlling
/// pty's name when it is the terminal, else `/dev/std*`, with the host
/// stream's file type.
fn implicit_stdio_label_mode(
    pty_table: &parking_lot::Mutex<crate::vfs::PtyTable>,
    fd: i32,
) -> (String, u32) {
    let label = if crate::host_tty::host_isatty(fd)
        && let Some(n) = pty_table.lock().controlling()
    {
        format!("/dev/pts/{n}")
    } else {
        match fd {
            0 => "/dev/stdin",
            1 => "/dev/stdout",
            _ => "/dev/stderr",
        }
        .to_string()
    };
    let mut host_st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: fd is a stdio fd; &host_st is a valid stat out-param.
    let mode = if unsafe { libc::fstat(fd, &mut host_st) } == 0 {
        (host_st.st_mode as u32 & LINUX_S_IFMT) | 0o620
    } else {
        LINUX_S_IFCHR | 0o620
    };
    (label, mode)
}

/// The stat record of an implicit (never reopened) stdio descriptor. One
/// answer for the dispatcher's own fd table and for a native process's
/// inherited implicit stdio.
pub(in crate::dispatch) fn implicit_stdio_stat_record(
    pty_table: &parking_lot::Mutex<crate::vfs::PtyTable>,
    fd: i32,
) -> StatRecord {
    let (label, mode) = implicit_stdio_label_mode(pty_table, fd);
    StatRecord::synthetic(&label, 0, mode).with_fs_identity(carrick_vfs::FsIdentity::Pipe)
}

/// Test-only pauses at the windows of the #3963 held-lower witnesses, each
/// armed for one thread so concurrently running tests never fire it.
#[cfg(test)]
pub(in crate::dispatch) mod test_pause {
    type Hook = Box<dyn FnOnce() + Send>;

    /// One pause site: hooks armed per thread, each run once on its own
    /// thread (concurrent tests arming the same site never clobber each
    /// other's hook).
    pub(in crate::dispatch) struct ThreadPause(
        std::sync::Mutex<Vec<(std::thread::ThreadId, Hook)>>,
    );

    impl ThreadPause {
        const fn new() -> Self {
            Self(std::sync::Mutex::new(Vec::new()))
        }

        /// Run `hook` once, at this site's next window on the calling
        /// thread.
        pub(in crate::dispatch) fn arm(&self, hook: Hook) {
            let me = std::thread::current().id();
            let mut armed = self.0.lock().unwrap();
            armed.retain(|(thread, _)| *thread != me);
            armed.push((me, hook));
        }

        pub(in crate::dispatch) fn pause(&self) {
            let me = std::thread::current().id();
            let hook = {
                let mut armed = self.0.lock().unwrap();
                armed
                    .iter()
                    .position(|(thread, _)| *thread == me)
                    .map(|at| armed.swap_remove(at).1)
            };
            if let Some(hook) = hook {
                hook();
            }
        }
    }

    /// Between `description_stat_record` taking its raw view of a
    /// `HostFile` descriptor and the host `fstat` of that number: the
    /// window a concurrent re-target of the description must not close the
    /// borrowed fd in.
    pub(in crate::dispatch) static HOST_FSTAT: ThreadPause = ThreadPause::new();

    /// Between `with_held_lower_copied_up` verifying the copied-up
    /// descriptor as the held file and applying the change (and its set-ID
    /// cleanup) through it: the window a rename or replace of the name
    /// must not redirect the change in.
    pub(in crate::dispatch) static HELD_LOWER_VERIFIED: ThreadPause = ThreadPause::new();

    /// After an earlier caller classified the description as lower, before
    /// this operation snapshots it. A peer can publish the upper here.
    pub(in crate::dispatch) static HELD_LOWER_BEFORE_SNAPSHOT: ThreadPause = ThreadPause::new();
}
