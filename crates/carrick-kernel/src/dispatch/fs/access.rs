//! Access-control (DAC) helpers for the fs syscall handlers: `access`/
//! `faccessat` resolution and the real owner+mode permission checks used on
//! `--fs host`. Split out of `dispatch/fs.rs` (WS-F3) as `impl SyscallDispatcher`
//! methods — method resolution is type-based, so the intra-dispatcher `self.…`
//! calls are unaffected by living in a separate file.
use super::*;
use crate::linux_abi::LINUX_ELOOP;

impl<'a> FsView<'a> {
    pub(super) fn access_at(
        &self,
        context: &crate::kernel::KernelContext,
        dirfd: u64,
        pathname: u64,
        mode: u64,
        flags: u64,
        memory: &impl CurrentMmMemory,
    ) -> Result<DispatchOutcome, DispatchError> {
        if LinuxAccessMode::from_bits(mode).is_none() || !linux_access_flags_are_supported(flags) {
            return Ok(DispatchOutcome::errno(LINUX_EINVAL));
        }

        let path = read_guest_c_string(memory, pathname)?;
        if path.is_empty() {
            if flags & LINUX_AT_EMPTY_PATH == 0 {
                return Ok(DispatchOutcome::errno(LINUX_ENOENT));
            }
            if dirfd == LINUX_AT_FDCWD {
                let cwd = self.captured_fs_context().cwd();
                return Ok(self.access_resolved_path(Some(context), &cwd, mode, flags));
            }
            return Ok(self.fd_access(context, dirfd as i32, mode));
        }

        if let Some(outcome) = self.fast_root_f_ok_absolute(dirfd, &path, mode, flags) {
            return Ok(outcome);
        }

        if let Some(outcome) = self.fast_trusted_dirfd_f_ok(dirfd, &path, mode, flags) {
            return Ok(outcome);
        }

        let path = self.resolve_at_path(dirfd, &path)?;
        // A numeric `/proc/<pid>` can name a logical HVPatch process that has
        // no host pid.  Resolve that graph-backed synthetic leaf before the
        // context-free symlink follower asks ProcVfs to lstat it: ProcVfs has
        // no KernelContext at that boundary, so it must conservatively report
        // the numeric leaf absent.  LTP's tst_memutils setup performs exactly
        // this `access("/proc/<peer>/oom_score_adj", F_OK)` check before it
        // writes the peer's OOM bias; reaching `synthetic_access` only after
        // `canonicalize_following` made the graph-aware implementation
        // unreachable.
        if let Some(outcome) = self.synthetic_access(context, &path, mode) {
            return Ok(outcome);
        }
        let path = if flags & LINUX_AT_SYMLINK_NOFOLLOW == 0 {
            self.canonicalize_following(&path)?
        } else {
            path
        };
        Ok(self.access_resolved_path(Some(context), &path, mode, flags))
    }

    /// Trusted-dirfd sibling of [`Self::fast_root_f_ok_absolute`]: a root
    /// `faccessat(dirfd, name, F_OK)` through a TRUSTED host dirfd is ONE
    /// `fstatat(host_dirfd, name, AT_NOFOLLOW)`. A symlink child falls back —
    /// F_OK follows the link, and following must resolve under the GUEST
    /// root, not the host's. Missing is authoritative (the scratch is the
    /// merged truth and no mount claims the path).
    fn fast_trusted_dirfd_f_ok(
        &self,
        dirfd: u64,
        path: &str,
        mode: u64,
        flags: u64,
    ) -> Option<DispatchOutcome> {
        if mode != 0 || flags != 0 {
            return None;
        }
        let name = Self::trusted_lane_component(path)?;
        let (dir_path, host_dir) = self.trusted_dir_of(dirfd)?;
        if !host_dir
            .namespace_is_current_against(self.fs.rootfs_vfs.overlay.structural_generation())
        {
            return None;
        }
        self.trusted_child_path(&dir_path, name)?;
        // access(2) checks the REAL ids; mirror `fast_root_f_ok_absolute`.
        if !self.cred_snapshot().ruid.is_root() {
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
                Some(DispatchOutcome::errno(LINUX_ENOENT))
            } else {
                None
            };
        }
        if st.st_mode as u32 & libc::S_IFMT as u32 == libc::S_IFLNK as u32 {
            return None;
        }
        Some(DispatchOutcome::Returned { value: 0 })
    }

    fn fast_root_f_ok_absolute(
        &self,
        dirfd: u64,
        path: &str,
        mode: u64,
        flags: u64,
    ) -> Option<DispatchOutcome> {
        if dirfd != LINUX_AT_FDCWD || mode != 0 || flags != 0 {
            return None;
        }
        if self
            .captured_fs_context()
            .chroot_root()
            .as_deref()
            .is_some_and(|r| r != "/")
        {
            return None;
        }
        if !path.starts_with('/')
            || path.starts_with("/proc")
            || path.starts_with("/sys")
            || path.starts_with("/dev")
            || path.split('/').any(|component| component == "..")
            || self.fs.vfs_mounts.resolve(path).is_some()
        {
            return None;
        }
        if !self.cred_snapshot().ruid.is_root() {
            return None;
        }
        let follow = flags & LINUX_AT_SYMLINK_NOFOLLOW == 0;
        match self.fs.rootfs_vfs.dentry_stat(path, follow) {
            Ok(_) => Some(DispatchOutcome::Returned { value: 0 }),
            Err(LINUX_ENOENT) => Some(DispatchOutcome::errno(LINUX_ENOENT)),
            Err(LINUX_ENOTDIR) => Some(DispatchOutcome::errno(LINUX_ENOTDIR)),
            Err(LINUX_ELOOP) => Some(DispatchOutcome::errno(LINUX_ELOOP)),
            Err(_) => self
                .fs
                .rootfs_vfs
                .overlay
                .stat_cache_lookup(path)
                .map(|_| DispatchOutcome::Returned { value: 0 }),
        }
    }

    /// `context` is `None` for a native (ring-owned) caller: a synthetic
    /// `/proc` or `/sys` path is then unrouted (ENOSYS), never answered
    /// for some other process.
    pub(in crate::dispatch) fn access_resolved_path(
        &self,
        context: Option<&crate::kernel::KernelContext>,
        path: &str,
        mode: u64,
        flags: u64,
    ) -> DispatchOutcome {
        // Synthetic /proc /sys paths bypass the rootfs/overlay
        // layered view: they have their own permission model.
        match context {
            Some(context) => {
                if let Some(outcome) = self.synthetic_access(context, path, mode) {
                    return outcome;
                }
            }
            None if crate::vfs::may_be_synthetic_virtual_path(path) => {
                return DispatchOutcome::errno(carrick_abi::LINUX_ENOSYS);
            }
            None => {}
        }
        if flags & LINUX_AT_SYMLINK_NOFOLLOW != 0 {
            let metadata = if let Some(m) = self.fs.vfs_mounts.resolve(path) {
                m.vfs
                    .lookup_nofollow(&m.full_path)
                    .map(|md| vfs_md_to_rootfs_md(path, &md))
            } else {
                self.fs
                    .rootfs_vfs
                    .lookup_nofollow(path)
                    .map(|md| vfs_md_to_rootfs_md(path, &md))
            };
            match metadata {
                Ok(md) if md.kind == RootFsEntryKind::Symlink => {
                    return access_metadata(&md, mode);
                }
                Ok(_) => {}
                Err(errno) => return DispatchOutcome::errno(errno),
            }
        }
        // VFS mounts (e.g. /dev/shm BindVfs) own their lookup — consult them
        // first, otherwise an `access("/dev/shm", F_OK)` falls through to
        // rootfs_vfs which doesn't know about the mounted directory and
        // returns ENOENT. (LTP's tst_test uses this access call to choose
        // /dev/shm vs a tmpdir for its SHM file; ENOENT here makes the
        // tmpdir branch fire spuriously.)
        use carrick_vfs::Vfs as _;
        if let Some(m) = self.fs.vfs_mounts.resolve(path) {
            return match m.vfs.lookup(&m.full_path) {
                Ok(md) => access_metadata(&vfs_md_to_rootfs_md(path, &md), mode),
                Err(errno) => DispatchOutcome::errno(errno),
            };
        }
        // Real DAC check when the backend exposes owner+mode (--fs host):
        // access(2) tests the REAL ids, faccessat(AT_EACCESS) the effective.
        if let Some(outcome) = self.dac_access(path, mode, flags & LINUX_AT_EACCESS != 0) {
            return outcome;
        }
        // Fallback (no real owner/mode, e.g. --fs memory): legacy root model.
        // AT_SYMLINK_NOFOLLOW doesn't change the access mask in our compat
        // layer, so we use the default lookup.
        match self.fs.rootfs_vfs.lookup(path) {
            Ok(md) => access_metadata(&vfs_md_to_rootfs_md(path, &md), mode),
            Err(errno) => DispatchOutcome::errno(errno),
        }
    }

    /// THE identity every file-permission check uses: `fsuid`/`fsgid`, not
    /// `euid`/`egid`.
    ///
    /// setfsuid(2): "All of the file-access permission checks that were
    /// previously performed with the effective UID are now performed with the
    /// fsuid." capabilities(7) adds the half that bites hardest — an fsuid
    /// transition 0 -> nonzero drops `CAP_DAC_OVERRIDE`, `CAP_DAC_READ_SEARCH`
    /// and `CAP_FOWNER` from the effective set, so the root bypass must key on
    /// fsuid too. Checking `euid.is_root()` let a process that had dropped only
    /// its fsuid keep full root file access (LTP setfsuid04).
    ///
    /// `fsuid`/`fsgid` track `euid`/`egid` through every `set*uid`/`set*gid`
    /// (see `dispatch::creds`), so this differs from the old behaviour ONLY
    /// after a deliberate `setfsuid`/`setfsgid` split — which is exactly the
    /// case that was wrong. Routing every check through one accessor is what
    /// stops the euid and fsuid families drifting apart again: the overlay-side
    /// checks in `fs.rs` already used fsuid while these used euid.
    pub(super) fn dac_identity(&self) -> (carrick_abi::NsUid, carrick_abi::NsGid) {
        let creds = self.cred_snapshot();
        (creds.fsuid, creds.fsgid)
    }

    /// True iff the caller keeps the DAC-override capabilities. See
    /// [`Self::dac_identity`] — this is fsuid, never euid.
    pub(super) fn dac_overrides_permissions(&self) -> bool {
        self.cred_snapshot().fsuid.is_root()
    }

    /// DAC check for `path` using the backend's real owner+mode (`--fs host`).
    /// Returns `None` when the backend can't supply owner/mode (so the caller
    /// falls back to the legacy root model). `use_effective` selects the
    /// filesystem identity (fsuid/fsgid) vs the REAL ids — access(2) is
    /// deliberately different from every other check here: it answers "could
    /// the real user do this", so it keeps ruid/rgid.
    fn dac_access(&self, path: &str, mask: u64, use_effective: bool) -> Option<DispatchOutcome> {
        let real = self.fs.rootfs_vfs.overlay.real_stat(path, true)?;
        let creds = self.cred_snapshot();
        let (uid, gid) = if use_effective {
            (creds.fsuid, creds.fsgid)
        } else {
            (creds.ruid, creds.rgid)
        };
        // Pathname resolution requires search (execute) permission on EVERY
        // ancestor directory; a single non-searchable parent denies access to
        // anything beneath it regardless of the leaf's own mode.
        if let Some(errno) = self.dac_ancestors_searchable(path, uid, gid) {
            return Some(DispatchOutcome::errno(errno));
        }
        let is_dir = matches!(real.kind, RootFsEntryKind::Directory);
        Some(
            match crate::dispatch::dac_check(uid, gid, real.uid, real.gid, real.mode, is_dir, mask)
            {
                Ok(()) => DispatchOutcome::Returned { value: 0 },
                Err(errno) => DispatchOutcome::errno(errno),
            },
        )
    }

    /// DAC for `open(2)` on `--fs host`. `access` is the O_ACCMODE bits;
    /// `want_create` is set for O_CREAT; `want_trunc` is set when O_TRUNC
    /// will truncate an existing file (requiring write permission even with
    /// O_RDONLY, matching Linux). Returns `Some(errno)` to deny.
    /// Root bypasses (so we short-circuit when euid==0).
    pub(in crate::dispatch) fn dac_open_check(
        &self,
        path: &str,
        access: u64,
        want_create: bool,
        want_trunc: bool,
    ) -> Option<LinuxErrno> {
        if self.dac_overrides_permissions() {
            return None;
        }
        let (uid, gid) = self.dac_identity();
        match self.fs.rootfs_vfs.overlay.real_stat(path, true) {
            Some(real) => {
                // Existing file: ancestor search + the requested access.
                if let Some(e) = self.dac_ancestors_searchable(path, uid, gid) {
                    return Some(e);
                }
                let is_dir = matches!(real.kind, RootFsEntryKind::Directory);
                let mut mask = 0u64;
                if access != LINUX_O_WRONLY {
                    mask |= LINUX_R_OK;
                }
                if access == LINUX_O_WRONLY || access == LINUX_O_RDWR || (want_trunc && !is_dir) {
                    mask |= LINUX_W_OK;
                }
                crate::dispatch::dac_check(uid, gid, real.uid, real.gid, real.mode, is_dir, mask)
                    .err()
            }
            None if want_create => {
                // Creating: need search down to, and write on, the parent dir.
                let parent = std::path::Path::new(path)
                    .parent()
                    .map(|p| {
                        let s = p.to_string_lossy().into_owned();
                        if s.is_empty() { "/".to_string() } else { s }
                    })
                    .unwrap_or_else(|| "/".to_string());
                if let Some(e) = self.dac_ancestors_searchable(&parent, uid, gid) {
                    return Some(e);
                }
                self.fs
                    .rootfs_vfs
                    .overlay
                    .real_stat(&parent, true)
                    .and_then(|p| {
                        crate::dispatch::dac_check(
                            uid,
                            gid,
                            p.uid,
                            p.gid,
                            p.mode,
                            true,
                            LINUX_W_OK | LINUX_X_OK,
                        )
                        .err()
                    })
            }
            None => None,
        }
    }

    /// DAC write-permission check on an EXISTING file, for the path mutators
    /// that need it (truncate; the linkat new-path parent). Returns
    /// `Some(EACCES)` when the caller lacks write on `path`. Root (euid 0)
    /// bypasses — CAP_DAC_OVERRIDE, and the hot path. Returns `None` when the
    /// backend can't supply real owner/mode (e.g. `--fs memory`), leaving the
    /// op to the backend. Ancestor search permission is already enforced by
    /// `resolve_at_path`/`check_search_access`, so this gates only the leaf.
    pub(super) fn may_write(&self, path: &str) -> Option<LinuxErrno> {
        if self.dac_overrides_permissions() {
            return None;
        }
        let (uid, gid) = self.dac_identity();
        let real = self.fs.rootfs_vfs.overlay.real_stat(path, true)?;
        let is_dir = matches!(real.kind, RootFsEntryKind::Directory);
        crate::dispatch::dac_check(uid, gid, real.uid, real.gid, real.mode, is_dir, LINUX_W_OK)
            .err()
    }

    /// Check the already admitted directory object, retaining its identity
    /// through publication rather than resolving its name a second time.
    pub(super) fn may_write_admitted_parent(
        &self,
        parent: &carrick_vfs::vfs::rootfs::ResolvedParent,
    ) -> Result<(), LinuxErrno> {
        if self.dac_overrides_permissions() {
            return Ok(());
        }
        let Some(fd) = parent.parent_fd.as_ref() else {
            let parent_path = parent
                .rel
                .as_path()
                .parent()
                .unwrap_or(std::path::Path::new(""));
            return self
                .may_write(&format!("/{}", parent_path.display()))
                .map_or(Ok(()), Err);
        };
        use std::os::fd::AsRawFd;
        let mut stat: libc::stat = unsafe { core::mem::zeroed() };
        if unsafe { libc::fstat(fd.as_raw_fd(), &mut stat) } != 0 {
            return Err(LINUX_ENOENT);
        }
        let record = self
            .fs
            .rootfs_vfs
            .get_or_fill_host_inode(fd.as_raw_fd(), &stat);
        let (uid, gid) = self.dac_identity();
        crate::dispatch::dac_check(
            uid,
            gid,
            record.uid,
            record.gid,
            record.mode,
            true,
            LINUX_W_OK,
        )
    }

    /// Validate an `execve(2)`/`execveat(2)` target the way the kernel does
    /// BEFORE it reads the image: resolve the path (surfacing ENOENT / ENOTDIR /
    /// ELOOP / ENAMETOOLONG and the no-search-permission EACCES) and require
    /// execute permission on the final file. Called before shebang resolution so
    /// that a non-executable `#!` script is EACCES rather than a followed
    /// interpreter (matching Linux). The ELF/shebang FORMAT check (ENOEXEC) is
    /// left to image-load time. (execve03 / execveat02 / execve02.)
    // Called from the carrier's execve path.
    pub(crate) fn check_exec_source(
        &self,
        _path: &str,
        source: &crate::dispatch::executable_authority::ExecSource,
    ) -> Result<(), LinuxErrno> {
        let (uid, gid) = self.dac_identity();
        source.exec_access_errno(uid, gid)
    }

    pub(crate) fn check_exec_target(&self, path: &str) -> Result<(), LinuxErrno> {
        let host_fallback = self.exec_host_fs_fallback();
        if self.read_exec_file_head(path, 1).is_some()
            || (host_fallback && std::fs::metadata(path).is_ok_and(|m| m.is_file()))
        {
            return self.exec_access_errno(path).map_or(Ok(()), Err);
        }
        match self.canonicalize_following(path) {
            Err(errno) if errno == crate::linux_abi::LINUX_ELOOP => Err(errno),
            Ok(resolved)
                if self
                    .layered_lstat(&resolved)
                    .is_ok_and(|md| md.kind == RootFsEntryKind::Directory) =>
            {
                Err(crate::linux_abi::LINUX_EACCES)
            }
            _ => match self.resolve_at_path(LINUX_AT_FDCWD, path) {
                Ok(_) => Err(LINUX_ENOENT),
                Err(errno) => Err(errno),
            },
        }
    }

    /// Execute-permission (`X_OK`) DAC check on an EXISTING exec target. Uses the
    /// backend's real owner+mode (`--fs host`); falls back to the layered
    /// metadata mode + tracked owner (`--fs memory`). Even root fails a regular
    /// file that carries NO execute bit — `dac_check` encodes the one case where
    /// `CAP_DAC_OVERRIDE` does not apply (`mode & 0o111 == 0 -> EACCES`).
    fn exec_access_errno(&self, path: &str) -> Option<LinuxErrno> {
        let (fsuid, fsgid) = self.dac_identity();
        if let Some(real) = self.fs.rootfs_vfs.overlay.real_stat(path, true) {
            let is_dir = matches!(real.kind, RootFsEntryKind::Directory);
            return crate::dispatch::dac_check(
                fsuid, fsgid, real.uid, real.gid, real.mode, is_dir, LINUX_X_OK,
            )
            .err();
        }
        let md = self.layered_metadata(path).ok()?;
        let is_dir = md.kind == RootFsEntryKind::Directory;
        let (uid, gid) = self
            .fs
            .rootfs_vfs
            .overlay
            .get_owner(path)
            .unwrap_or((carrick_abi::NsUid::ROOT, carrick_abi::NsGid::ROOT));
        crate::dispatch::dac_check(fsuid, fsgid, uid, gid, md.mode, is_dir, LINUX_X_OK).err()
    }

    /// Verify the caller has search (X) permission on every ancestor directory
    /// of `path`. Returns `Some(EACCES)` on the first non-searchable parent.
    fn dac_ancestors_searchable(
        &self,
        path: &str,
        uid: carrick_abi::NsUid,
        gid: carrick_abi::NsGid,
    ) -> Option<LinuxErrno> {
        let p = std::path::Path::new(path);
        // ancestors() yields the path itself first; skip it — we only gate the
        // parent directories.
        for anc in p.ancestors().skip(1) {
            let s = anc.to_string_lossy();
            if s.is_empty() || s == "/" {
                continue;
            }
            if let Some(real) = self.fs.rootfs_vfs.overlay.real_stat(&s, true)
                && matches!(real.kind, RootFsEntryKind::Directory)
                && crate::dispatch::dac_check(
                    uid, gid, real.uid, real.gid, real.mode, true, LINUX_X_OK,
                )
                .is_err()
            {
                return Some(LINUX_EACCES);
            }
        }
        None
    }

    pub(crate) fn validate_directory_search_as(
        &self,
        path: &str,
        uid: carrick_abi::NsUid,
        gid: carrick_abi::NsGid,
        supplementary_groups: &[carrick_abi::NsGid],
    ) -> Result<String, LinuxErrno> {
        let resolved = self.canonicalize_following(path)?;
        let metadata = self.layered_metadata(&resolved)?;
        if metadata.kind != RootFsEntryKind::Directory {
            return Err(crate::linux_abi::LINUX_ENOTDIR);
        }
        for ancestor in std::path::Path::new(&resolved).ancestors().skip(1) {
            let ancestor = ancestor.to_string_lossy();
            if ancestor.is_empty() || ancestor == "/" {
                continue;
            }
            if let Some(real) = self.fs.rootfs_vfs.overlay.real_stat(&ancestor, true)
                && matches!(real.kind, RootFsEntryKind::Directory)
            {
                dac_search_directory_with_supplementary_groups(
                    uid,
                    gid,
                    supplementary_groups,
                    real.uid,
                    real.gid,
                    real.mode,
                )?;
            }
        }
        let (owner_uid, owner_gid, mode) = self
            .fs
            .rootfs_vfs
            .overlay
            .real_stat(&resolved, true)
            .map(|real| (real.uid, real.gid, real.mode))
            .unwrap_or_else(|| {
                let (owner_uid, owner_gid) = self
                    .fs
                    .rootfs_vfs
                    .overlay
                    .get_owner(&resolved)
                    .unwrap_or((carrick_abi::NsUid::ROOT, carrick_abi::NsGid::ROOT));
                (owner_uid, owner_gid, metadata.mode)
            });
        dac_search_directory_with_supplementary_groups(
            uid,
            gid,
            supplementary_groups,
            owner_uid,
            owner_gid,
            mode,
        )?;
        Ok(resolved)
    }

    fn fd_access(
        &self,
        context: &crate::kernel::KernelContext,
        fd: i32,
        mode: u64,
    ) -> DispatchOutcome {
        let Some(open_file) = self.open_file(fd) else {
            return DispatchOutcome::errno(LINUX_EBADF);
        };
        let Some(open) = crate::kernel::FileDescription::inspect(&open_file.description) else {
            return synthetic_readonly_access(mode);
        };
        match &*open {
            OpenDescription::Closed { .. } => DispatchOutcome::errno(LINUX_EBADF),
            OpenDescription::File { metadata, .. }
            | OpenDescription::HostFile { metadata, .. }
            | OpenDescription::Directory { metadata, .. } => access_metadata(metadata, mode),
            OpenDescription::InMemoryFile { writable, .. } => {
                if (mode & LINUX_X_OK != 0) || (mode & LINUX_W_OK != 0 && !*writable) {
                    DispatchOutcome::errno(LINUX_EACCES)
                } else {
                    DispatchOutcome::Returned { value: 0 }
                }
            }
            OpenDescription::SyntheticFile { path, .. } => self
                .synthetic_access(context, path, mode)
                .unwrap_or(DispatchOutcome::errno(LINUX_ENOENT)),
            OpenDescription::ProcExecutable { .. } => {
                if mode & LINUX_W_OK != 0 {
                    DispatchOutcome::errno(LINUX_EACCES)
                } else {
                    DispatchOutcome::Returned { value: 0 }
                }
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
            | OpenDescription::SyntheticDevice { .. }
            | OpenDescription::VirtualConsole { .. }
            | OpenDescription::Netlink { .. }
            | OpenDescription::InMemorySocket { .. }
            | OpenDescription::Packet { .. } => synthetic_readonly_access(mode),
        }
    }

    fn synthetic_access(
        &self,
        context: &crate::kernel::KernelContext,
        path: &str,
        mode: u64,
    ) -> Option<DispatchOutcome> {
        if !crate::vfs::may_be_synthetic_virtual_path(path) {
            return None;
        }
        let proc_ctx = match self.synthetic_proc_context(context) {
            Ok(proc_ctx) => proc_ctx,
            Err(busy) => return Some(busy.into_owner_wait()),
        };
        if crate::vfs::is_synthetic_virtual_file(path, &proc_ctx) {
            return Some(synthetic_readonly_access_for_path(path, mode));
        }
        // `/proc/<pid>` and its `task/` tree for a PEER exist only in the
        // kernel task graph — see `path_stat_record`. Without this,
        // `access("/proc/<peer>", F_OK)` fell through to `Vfs::lookup`, which
        // carries no context and asks Darwin's process table.
        if crate::vfs::proc::synthetic_dir_entries(path, &proc_ctx).is_some() {
            // A `/proc` directory is r-xr-xr-x: readable and searchable, never
            // writable (LTP `tgkill03` probes `R_OK`).
            return Some(synthetic_readonly_access_with_errno(mode, LINUX_EACCES));
        }
        // A PEER's `/proc/<pid>/ns/<type>` magic symlink, same reason: the
        // context-free recogniser resolves the pid against the host process
        // table and cannot see a process that is a thread of this carrier.
        if crate::vfs::proc::proc_ns_link_target_with_context(path, &proc_ctx).is_some() {
            return Some(synthetic_readonly_access_with_errno(mode, LINUX_EACCES));
        }
        None
    }

    define_syscall! {
        fn faccessat(this, cx, dirfd: u64, pathname: GuestPtr, mode: u64) {
            // Linux's `faccessat` (syscall 48) takes only (dirfd, pathname, mode).
            // The 4-arg form with flags is `faccessat2` (syscall 439). We were
            // erroneously reading x3 as flags here, which is whatever uninit
            // register state the caller had — making glibc see EINVAL for normal
            // access(F_OK)-style calls and abort with "stack smashing detected".
            this.access_at(cx.kernel, dirfd, pathname.0, mode, 0, &*cx.memory)
        }

        fn faccessat2(this, cx, dirfd: u64, pathname: GuestPtr, mode: u64, flags: u64) {
            this.access_at(cx.kernel, dirfd, pathname.0, mode, flags, &*cx.memory)
        }
    }
}

fn dac_search_directory_with_supplementary_groups(
    uid: carrick_abi::NsUid,
    gid: carrick_abi::NsGid,
    supplementary_groups: &[carrick_abi::NsGid],
    file_uid: carrick_abi::NsUid,
    file_gid: carrick_abi::NsGid,
    file_mode: u32,
) -> Result<(), LinuxErrno> {
    let matching_gid = if gid == file_gid || supplementary_groups.contains(&file_gid) {
        file_gid
    } else {
        gid
    };
    crate::dispatch::dac_check(
        uid,
        matching_gid,
        file_uid,
        file_gid,
        file_mode,
        true,
        LINUX_X_OK,
    )
}

fn synthetic_readonly_access_for_path(path: &str, mode: u64) -> DispatchOutcome {
    let write_errno = if crate::vfs::proc::is_sysctl_leaf_path(path) {
        LINUX_EROFS
    } else {
        LINUX_EACCES
    };
    synthetic_readonly_access_with_errno(mode, write_errno)
}
