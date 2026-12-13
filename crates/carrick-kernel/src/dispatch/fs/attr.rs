//! File ownership, permissions, and timestamp syscall handlers and helpers:
//! `fchmod`, `fchmodat`, `fchmodat2`, `fchown`, `fchownat`, `utimensat`.
//! Split out of `dispatch/fs.rs` (WS-F3) as `impl SyscallDispatcher` methods.
use super::*;
use crate::linux_abi::{
    LINUX_AT_EMPTY_PATH, LINUX_AT_FDCWD, LINUX_AT_SYMLINK_NOFOLLOW, LINUX_EBADF, LINUX_EFAULT,
    LINUX_EINVAL, LINUX_ENOENT, LINUX_EOPNOTSUPP, LINUX_EPERM, LINUX_EROFS, LinuxErrno,
    LinuxTimespec,
};
use std::path::Path;
use std::sync::Arc;

/// Linux clears a regular file's set-user-ID (and set-group-ID, when the
/// file is group-executable) bits on chown — a security measure so a
/// chowned setuid binary can't grant the new owner's privileges. setgid
/// without group-exec is a mandatory-locking marker and is left alone.
/// The mode to write, or `None` when chown leaves `mode` as it is.
fn setid_cleared_on_chown(mode: u32) -> Option<u32> {
    let mut cleared = mode & !0o4000;
    if cleared & 0o2000 != 0 && cleared & 0o0010 != 0 {
        cleared &= !0o2000;
    }
    (cleared != mode).then_some(cleared)
}

impl<'a> FsView<'a> {
    /// [`setid_cleared_on_chown`] for the file `path` names. Only for a
    /// change applied by path; an fd change clears through its verified
    /// descriptor ([`Self::fclear_setid_on_chown`]).
    fn clear_setid_on_chown(&self, path: &str) {
        let Some(real) = self.fs.rootfs_vfs.overlay.real_stat(path, false) else {
            return;
        };
        if !matches!(real.kind, RootFsEntryKind::File) {
            return;
        }
        if let Some(mode) = setid_cleared_on_chown(real.mode) {
            let _ = self.fs.rootfs_vfs.set_mode(path, mode);
        }
    }

    /// [`setid_cleared_on_chown`] through the writable descriptor `fd`
    /// (#3963): the inode the caller verified, never whatever its name now
    /// resolves to. Strict: the host's refusal as a Linux errno.
    fn fclear_setid_on_chown(
        &self,
        fd: carrick_vfs::vfs::rootfs::MutableHostFd<'_>,
    ) -> Result<(), LinuxErrno> {
        let (mode, regular) = self.fs.rootfs_vfs.fget_mode(fd)?;
        match setid_cleared_on_chown(mode) {
            Some(mode) if regular => self.fs.rootfs_vfs.fset_mode(fd, mode),
            _ => Ok(()),
        }
    }

    /// Apply atime/mtime to an *open fd* — the `futimens(fd, …)` path.
    /// For a host-backed file we drive `futimens(2)` on the live host fd so a
    /// subsequent fstat/statx (which both read live on-disk times) observes
    /// the set value. For an in-memory `File`, we route through the overlay by
    /// path. `None` entries are UTIME_OMIT (left untouched).
    fn set_fd_times(
        &self,
        context: &crate::kernel::KernelContext,
        fd: i32,
        atime: Option<(i64, i64)>,
        mtime: Option<(i64, i64)>,
    ) -> DispatchOutcome {
        let Some(open_file) = self.open_file(fd) else {
            return DispatchOutcome::errno(LINUX_EBADF);
        };
        self.set_description_times(Some(context), &open_file.description, Fd(fd), atime, mtime)
    }

    pub(in crate::dispatch) fn set_description_times(
        &self,
        context: Option<&crate::kernel::KernelContext>,
        description: &Arc<crate::kernel::FileDescription>,
        fd: Fd,
        atime: Option<(i64, i64)>,
        mtime: Option<(i64, i64)>,
    ) -> DispatchOutcome {
        let Some(open) = crate::kernel::FileDescription::read_for_io(description) else {
            return DispatchOutcome::errno(LINUX_EBADF);
        };
        if context.is_none()
            && open
                .open_path()
                .is_some_and(|path| self.mutation_path_needs_task(context, path))
        {
            return DispatchOutcome::errno(carrick_abi::LINUX_ENOSYS);
        }
        match &*open {
            OpenDescription::HostFile {
                host_fd, metadata, ..
            } => {
                let carrick_vfs::vfs::rootfs::DescriptionHostFd::Mutable(writable) =
                    host_fd.layer_fd()
                else {
                    // A descriptor of the immutable cached lower (#3963):
                    // copy the HELD file up and set the times on the
                    // verified upper, never on the shared image-layer cache
                    // file this fd names.
                    let path = metadata.path.to_string_lossy().into_owned();
                    drop(open);
                    let result = self
                        .with_held_lower_copied_up(description, |upper| {
                            self.fs.rootfs_vfs.fset_times(upper, atime, mtime)
                        })
                        .and_then(|bound| match bound {
                            Some(()) => Ok(()),
                            None => self
                                .fs
                                .rootfs_vfs
                                .set_times(&path, atime, mtime, false)
                                .or_else(backend_errno),
                        });
                    return match result {
                        Ok(()) => {
                            self.fs.rootfs_vfs.notify_inode_changed(&path, None);
                            DispatchOutcome::Returned { value: 0 }
                        }
                        Err(errno) => DispatchOutcome::errno(errno),
                    };
                };
                if let Err(errno) = self.fs.rootfs_vfs.fset_times(writable, atime, mtime) {
                    // Best-effort: don't abort the caller on a failed
                    // timestamp set (see the path-branch rationale).
                    crate::probes::fs_op(
                        "set_fd_times:futimens_err_besteffort",
                        &format!("fd={} errno={}", fd.0, errno.get()),
                        errno.get(),
                    );
                } else {
                    let p = metadata.path.to_string_lossy();
                    if !p.is_empty() && !p.starts_with("/__carrick_") {
                        self.fs.rootfs_vfs.notify_inode_changed(&p, None);
                    }
                    self.invalidate_dentry_host_fd(host_fd.raw());
                }
                DispatchOutcome::Returned { value: 0 }
            }
            OpenDescription::File { metadata, .. }
            | OpenDescription::Directory { metadata, .. } => {
                let path = metadata.path.to_string_lossy().into_owned();
                drop(open);
                if let Some(m) = self.fs.vfs_mounts.resolve(&path) {
                    return match m.vfs.set_times(&m.full_path, atime, mtime, false) {
                        Ok(()) => {
                            self.fs.rootfs_vfs.notify_inode_changed(&path, None);
                            DispatchOutcome::Returned { value: 0 }
                        }
                        Err(errno) => DispatchOutcome::errno(errno),
                    };
                }
                // fd-based futimens: the descriptor already refers to the
                // resolved inode, so never re-follow (nofollow = false).
                match self.fs.rootfs_vfs.set_times(&path, atime, mtime, false) {
                    Ok(()) | Err(carrick_vfs::fs_backend::BackendError::Unsupported) => {
                        DispatchOutcome::Returned { value: 0 }
                    }
                    Err(carrick_vfs::fs_backend::BackendError::Host(errno)) => {
                        DispatchOutcome::errno(errno)
                    }
                    Err(_) => DispatchOutcome::errno(LINUX_EROFS),
                }
            }
            // Directories, synthetic /proc files, pipes, sockets, anon_inode
            // fds: accept as a no-op (matches Linux's permissive behaviour for
            // the cases tooling actually exercises; we can't persist times for
            // the non-file kinds).
            _ => DispatchOutcome::Returned { value: 0 },
        }
    }

    /// `chmod` of a path: the `fchmodat`/`fchmodat2` body, shared by the
    /// syscalls (`context` is the caller's) and a ring task's staged
    /// [`carrick_core_abi::host_file::HostFileOp::Fchmodat`] (`None`: the
    /// carrier's native scope supplies the caller's credentials, and a path
    /// that needs a task's notification or synthetic view is ENOSYS, which
    /// the venue refuses). `nofollow` is `fchmodat2`'s validated
    /// `AT_SYMLINK_NOFOLLOW`.
    pub(in crate::dispatch) fn chmod_path(
        &self,
        context: Option<&crate::kernel::KernelContext>,
        dirfd: u64,
        path: &str,
        mode: u64,
        nofollow: bool,
    ) -> Result<DispatchOutcome, DispatchError> {
        if path.is_empty() {
            return Ok(DispatchOutcome::errno(LINUX_ENOENT));
        }
        let resolved = self.resolve_at_path(dirfd, path)?;
        // Linux cannot change a SYMLINK's mode — no filesystem it ships
        // implements it — so `fchmodat2(..., AT_SYMLINK_NOFOLLOW)` on a
        // symlink is EOPNOTSUPP. On anything else the flag is a no-op,
        // because there is no link to avoid following. Treating the flag
        // as purely advisory instead silently chmod'd the link's TARGET,
        // which is the one thing the caller asked not to happen (Go's
        // `TestFchmodat`, measured against the Docker oracle:
        // `fchmodat2(symlink, AT_SYMLINK_NOFOLLOW)` = -1/EOPNOTSUPP there
        // and 0 here).
        if nofollow
            && self
                .layered_lstat(&resolved)
                .is_ok_and(|md| md.kind == RootFsEntryKind::Symlink)
        {
            return Ok(DispatchOutcome::errno(LINUX_EOPNOTSUPP));
        }
        // chmod(2) FOLLOWS a final symlink — it changes the TARGET's mode, not
        // the link's (test_posix.test_chmod_dir_symlink). resolve_at_path stops
        // at the link itself, so dereference it here. A dangling/failed follow
        // falls back to the link path unchanged.
        let resolved = self.canonicalize_following(&resolved).unwrap_or(resolved);
        if self.mutation_path_needs_task(context, &resolved) {
            return Ok(DispatchOutcome::errno(carrick_abi::LINUX_ENOSYS));
        }
        if self.is_task_synthetic_path(context, &resolved)? {
            return Ok(DispatchOutcome::Returned { value: 0 });
        }
        if let Err(errno) = self.layered_metadata(&resolved) {
            return Ok(DispatchOutcome::errno(errno));
        }
        if let Some(errno) = self.chmod_permission_errno(&resolved) {
            return Ok(DispatchOutcome::errno(errno));
        }
        let mode = self.maybe_clear_setgid(&resolved, (mode & 0o7777) as u32);
        if let Some(m) = self.fs.vfs_mounts.resolve(&resolved) {
            return match m.vfs.chmod(&m.full_path, mode) {
                Ok(()) => {
                    self.notify_attrib(context, None, &resolved);
                    Ok(DispatchOutcome::Returned { value: 0 })
                }
                Err(errno) => Ok(DispatchOutcome::errno(errno)),
            };
        }
        match self.fs.rootfs_vfs.set_mode(&resolved, mode) {
            Ok(()) | Err(carrick_vfs::fs_backend::BackendError::Unsupported) => {
                self.notify_attrib(context, None, &resolved);
                Ok(DispatchOutcome::Returned { value: 0 })
            }
            // The host refused the mode write (#3748): its errno.
            Err(carrick_vfs::fs_backend::BackendError::Host(errno)) => {
                Ok(DispatchOutcome::errno(errno))
            }
            Err(_) => Ok(DispatchOutcome::Returned { value: 0 }),
        }
    }

    /// inotify and dnotify `IN_ATTRIB` for a metadata change of `path`. A
    /// carrier-served change (`context` `None`) reaches here only for a path
    /// no watch covers ([`Self::mutation_path_needs_task`]).
    fn notify_attrib(
        &self,
        context: Option<&crate::kernel::KernelContext>,
        target_tid: Option<crate::thread::ThreadId>,
        path: &str,
    ) {
        self.inotify_attrib(path);
        if let Some(context) = context {
            self.dnotify_attrib_for_tid(context, path, target_tid);
        }
    }

    /// Linux clears the setgid bit (S_ISGID) on a chmod by an UNPRIVILEGED
    /// process whose effective gid doesn't match the file's group — so a
    /// non-owner-group user can't make a file setgid to a group it isn't in
    /// (chmod05/fchmod05). Root (euid==0) keeps the bit. carrick tracks only the
    /// effective gid (not supplementary groups), which is what the LTP tests
    /// exercise. Returns the mode to actually apply.
    fn maybe_clear_setgid(&self, path: &str, mode: u32) -> u32 {
        const S_ISGID: u32 = 0o2000;
        if mode & S_ISGID == 0 {
            return mode;
        }
        let creds = self.cred_snapshot();
        if creds.euid.is_root() {
            return mode;
        }
        let file_gid = self
            .fs
            .rootfs_vfs
            .overlay
            .get_owner(path)
            .map(|(_, g)| g)
            .unwrap_or(carrick_abi::NsGid::ROOT);
        if file_gid != creds.egid {
            return mode & !S_ISGID;
        }
        mode
    }

    /// `chown`'s owner and group arguments, each `None` for -1 (unchanged).
    pub(in crate::dispatch) fn chown_id_args(
        owner: u64,
        group: u64,
    ) -> (Option<carrick_abi::NsUid>, Option<carrick_abi::NsGid>) {
        (Self::chown_uid_arg(owner), Self::chown_gid_arg(group))
    }

    fn chown_uid_arg(arg: u64) -> Option<carrick_abi::NsUid> {
        let value = arg as u32;
        (value != u32::MAX).then_some(carrick_abi::NsUid::new(value))
    }

    fn chown_gid_arg(arg: u64) -> Option<carrick_abi::NsGid> {
        let value = arg as u32;
        (value != u32::MAX).then_some(carrick_abi::NsGid::new(value))
    }

    /// Stamp the owner (and, when inherited, the setgid bit) on a freshly
    /// created special node (mknod FIFO/device/socket), mirroring mkdirat's
    /// rule: a new inode's group is the creator's egid, UNLESS the parent
    /// directory is setgid (S_ISGID), in which case it inherits the parent's
    /// group but preserves its requested mode. Unlike a newly created directory,
    /// a non-directory node does not acquire S_ISGID from its parent. Without
    /// this the host assigns its own gid and a later stat reports the wrong
    /// st_gid (LTP mknod08 expects st_gid == the process egid because the parent
    /// isn't setgid).
    /// Record the creating process as the owner of a just-created node, with
    /// Linux's setgid-parent gid inheritance. Called by every path that
    /// materialises a new node — `openat(O_CREAT)`, `mknod`, and `bind(2)` on an
    /// AF_UNIX socket (`dispatch::net`), which is why this is `pub(super)`.
    pub(crate) fn stamp_new_node_owner(&self, path: &str, node_mode: u32) {
        const S_ISGID: u32 = 0o2000;
        let creds = self.cred_snapshot();
        let mut owner_gid = creds.egid;
        let mut inherited_gid = false;
        if let Some(parent) = Path::new(path).parent() {
            let parent_str = display_rootfs_path(parent);
            if let Ok(pmd) = self.layered_metadata(&parent_str)
                && pmd.mode & S_ISGID != 0
                && let Some((_, pgid)) = self.fs.rootfs_vfs.overlay.get_owner(&parent_str)
            {
                owner_gid = pgid;
                inherited_gid = true;
                let _ = self.fs.rootfs_vfs.set_mode(path, node_mode);
            }
        }
        if !creds.euid.is_root() || !owner_gid.is_root() || inherited_gid {
            let _ = self
                .fs
                .rootfs_vfs
                .set_owner(path, Some(creds.euid), Some(owner_gid));
        }
    }

    /// chown(2) permission, under the caller's own credentials: only a
    /// privileged process (`CAP_CHOWN`, modeled with the other file
    /// capabilities as fsuid 0, [`Self::dac_identity`]) changes an owner. The
    /// file's owner may leave the uid as it is (-1, or its own uid again) and
    /// set the group to one it is in (its fsgid or a supplementary group).
    /// Any other explicit uid or gid is EPERM; -1 for both changes nothing
    /// and is never refused. `owner` is the file's (uid, gid) as stat reports
    /// it; when the backend tracks no owner the caller is taken as the
    /// owner, as [`Self::chmod_permission_errno`] does, so it still may
    /// neither give the file away nor pick a foreign group.
    fn chown_permission_errno(
        &self,
        owner: Option<(carrick_abi::NsUid, carrick_abi::NsGid)>,
        uid: Option<carrick_abi::NsUid>,
        gid: Option<carrick_abi::NsGid>,
    ) -> Option<LinuxErrno> {
        if uid.is_none() && gid.is_none() {
            return None;
        }
        let creds = self.cred_snapshot();
        if creds.fsuid.is_root() {
            return None;
        }
        let (owner_uid, owner_gid) = match owner {
            Some((owner_uid, owner_gid)) => (owner_uid, Some(owner_gid)),
            None => (creds.fsuid, None),
        };
        let permitted = owner_uid == creds.fsuid
            && uid.is_none_or(|uid| uid == owner_uid)
            && gid.is_none_or(|gid| {
                Some(gid) == owner_gid || gid == creds.fsgid || self.current_groups().contains(&gid)
            });
        (!permitted).then_some(LINUX_EPERM)
    }

    /// chmod(2)/fchmod(2) permission: only the file owner or a process with
    /// CAP_FOWNER (modeled as euid==0) may change a file's mode; everyone else
    /// gets EPERM (Linux fs/attr.c chmod_common -> inode_owner_or_capable). When
    /// the backend can't supply an owner (the in-memory backend has no real
    /// owner/mode), we don't enforce — matching the legacy root model used
    /// elsewhere on that backend (and mirroring `maybe_clear_setgid`'s lookup).
    fn chmod_permission_errno(&self, path: &str) -> Option<LinuxErrno> {
        let creds = self.cred_snapshot();
        if creds.euid.is_root() {
            return None;
        }
        match self.fs.rootfs_vfs.overlay.get_owner(path) {
            Some((owner_uid, _)) if owner_uid != creds.euid => Some(LINUX_EPERM),
            _ => None,
        }
    }

    /// Apply chown to the file backing an fd, recording the guest-visible owner
    /// on the backend (durable via xattr on `--fs host`). Shared by `fchown` and
    /// `fchownat(..., AT_EMPTY_PATH)` so both record the owner identically.
    /// `fd` must already be validated by the caller.
    fn fchown_by_fd(
        &self,
        context: &crate::kernel::KernelContext,
        fd: i32,
        uid: Option<carrick_abi::NsUid>,
        gid: Option<carrick_abi::NsGid>,
    ) -> DispatchOutcome {
        match self.open_file(fd) {
            Some(of) => self.chown_description(Some(context), &of.description, uid, gid),
            None => DispatchOutcome::Returned { value: 0 },
        }
    }

    /// `chown` of an open description: the `fchown` body, shared by the
    /// syscalls and a ring task's staged
    /// [`carrick_core_abi::host_file::HostFileOp::Fchown`] (`context` as
    /// [`Self::chmod_path`]'s). A description with no file behind it (a
    /// pipe, socket or stdio stream) accepts the call as Linux's in-memory
    /// inodes do.
    pub(in crate::dispatch) fn chown_description(
        &self,
        context: Option<&crate::kernel::KernelContext>,
        description: &Arc<crate::kernel::FileDescription>,
        uid: Option<carrick_abi::NsUid>,
        gid: Option<carrick_abi::NsGid>,
    ) -> DispatchOutcome {
        let (path, host_file) =
            match crate::kernel::FileDescription::inspect(description).as_deref() {
                Some(OpenDescription::HostFile {
                    metadata, host_fd, ..
                }) => (
                    Some(metadata.path.to_string_lossy().into_owned()),
                    Some(host_fd.clone()),
                ),
                Some(
                    OpenDescription::File { metadata, .. }
                    | OpenDescription::Directory { metadata, .. },
                ) => (Some(metadata.path.to_string_lossy().into_owned()), None),
                _ => (None, None),
            };
        if let Some(path) = path.as_deref() {
            if self.mutation_path_needs_task(context, path) {
                return DispatchOutcome::errno(carrick_abi::LINUX_ENOSYS);
            }
            let mount = self.fs.vfs_mounts.resolve(path);
            let owner = match (&mount, &host_file) {
                (Some(m), _) => m.vfs.lookup(&m.full_path).ok().map(|md| {
                    (
                        carrick_abi::NsUid::new(md.uid),
                        carrick_abi::NsGid::new(md.gid),
                    )
                }),
                (None, Some(host_fd)) => Some(self.fs.rootfs_vfs.fget_owner(host_fd.raw())),
                (None, None) => self.fs.rootfs_vfs.overlay.get_owner(path),
            };
            if let Some(errno) = self.chown_permission_errno(owner, uid, gid) {
                return DispatchOutcome::errno(errno);
            }
            if mount.is_none()
                && host_file
                    .as_ref()
                    .is_some_and(HostFdRef::is_immutable_lower)
            {
                // A description of the immutable cached lower (#3963): the
                // owner lands on the verified copy of the HELD file, never
                // on the name (which may now be another file) or on the
                // shared image-layer cache file this fd names. The set-ID
                // cleanup goes through the same verified descriptor.
                let bound = self.with_held_lower_copied_up(description, |upper| {
                    self.fs.rootfs_vfs.fset_owner(upper, uid, gid)?;
                    self.fclear_setid_on_chown(upper)
                });
                let result = match bound {
                    Ok(Some(())) => Ok(()),
                    // A memory upper holds no descriptor: the change and its
                    // cleanup go by path.
                    Ok(None) => self
                        .fs
                        .rootfs_vfs
                        .set_owner(path, uid, gid)
                        .or_else(backend_errno)
                        .map(|()| self.clear_setid_on_chown(path)),
                    Err(errno) => Err(errno),
                };
                if let Err(errno) = result {
                    return DispatchOutcome::errno(errno);
                }
                if let Some(context) = context {
                    self.dnotify_attrib(context, path);
                }
                return DispatchOutcome::Returned { value: 0 };
            }
            if let Some(m) = mount {
                if let Err(errno) = m.vfs.chown(&m.full_path, uid, gid, false) {
                    return DispatchOutcome::errno(errno);
                }
            } else if let Err(carrick_vfs::fs_backend::BackendError::Host(errno)) =
                self.fs.rootfs_vfs.set_owner(path, uid, gid)
            {
                // The host refused the owner write (#3748): its errno, never
                // a success with the owner lost.
                return DispatchOutcome::errno(errno);
            }
            self.clear_setid_on_chown(path);
            if let Some(context) = context {
                self.dnotify_attrib(context, path);
            }
        }
        if let Some(host_fd) = host_file
            && let carrick_vfs::vfs::rootfs::DescriptionHostFd::Mutable(writable) =
                host_fd.layer_fd()
        {
            // Strict (#3963): a refused owner write is the host's errno,
            // never a success with the owner lost.
            if let Err(errno) = self.fs.rootfs_vfs.fset_owner(writable, uid, gid) {
                return DispatchOutcome::errno(errno);
            }
        }
        DispatchOutcome::Returned { value: 0 }
    }

    /// Run the metadata setter `apply` on the writable copy of the file a
    /// description's immutable-lower host descriptor HOLDS, then move the
    /// description onto that copy (#3963). Linux overlayfs keeps one inode
    /// across copy-up, so `fstat(fd)` and later fd metadata calls see the
    /// change.
    ///
    /// The operation is bound to the held inode, never to the name: the
    /// name is copied up (the #3615 staging), the copy is opened, and the
    /// opened descriptor must be the copy-up of the held file (its recorded
    /// origin is the held guest inode, the rule the verified `/proc/self/fd`
    /// reopen uses). A name that now resolves to another file (renamed
    /// over, unlinked, unlinked and replaced) refuses with `EROFS` and
    /// changes nothing; the refusal is counted under its
    /// [`HeldLowerRefusal`] reason and
    /// reported to the `carrick::copy_up` diagnostics target. `apply` writes through the verified descriptor, so a rename
    /// after the check cannot redirect it. Copy-up and setter errors return
    /// before anything is published. `Ok(None)`: the upper holds no host
    /// files, so the caller applies the change by path instead.
    ///
    /// Publication pins the held guest inode on the description (as the
    /// copied-up open path does), carries the file position, and keeps the
    /// lower descriptor open inside the new owner, so a reader that borrowed
    /// the lower fd number before the swap never sees it closed or reused.
    pub(in crate::dispatch) fn with_held_lower_copied_up<R>(
        &self,
        description: &Arc<crate::kernel::FileDescription>,
        apply: impl FnOnce(carrick_vfs::vfs::rootfs::MutableHostFd<'_>) -> Result<R, LinuxErrno>,
    ) -> Result<Option<R>, LinuxErrno> {
        // An upper with no host files (a memory upper over a host lower:
        // `carrick debug soft-run`, tests) has no descriptor to bind to or
        // re-target onto: the caller copies the name up and applies by path
        // (`None`). The lower is never written either way.
        if !self.fs.rootfs_vfs.overlay.serves_dentry_cache() {
            return Ok(None);
        }
        // 1. Snapshot the held file: an owner clone keeps the lower fd open
        //    for the whole operation.
        #[cfg(test)]
        super::test_pause::HELD_LOWER_BEFORE_SNAPSHOT.pause();
        let snapshot = description
            .inspect_kind(|open| match open {
                OpenDescription::HostFile {
                    host_fd,
                    metadata,
                    base,
                    ..
                } if host_fd.is_immutable_lower() => {
                    let held_host = host_fd.inode_identity()?;
                    Some((
                        metadata.path.to_string_lossy().into_owned(),
                        host_fd.clone(),
                        base.guest_ino().unwrap_or(held_host.ino),
                    ))
                }
                _ => None,
            })
            .flatten();
        let Some((path, held, held_guest_ino)) = snapshot else {
            // The caller observed LowerHeld before this function, but its
            // peer may have already published UpperBound. Apply the owned
            // operation to that current description, without re-resolving
            // the name or exposing contention as EBADF.
            let current = description
                .inspect_kind(|open| match open {
                    OpenDescription::HostFile { host_fd, .. } => Some(host_fd.clone()),
                    _ => None,
                })
                .flatten()
                .ok_or(LINUX_EBADF)?;
            return match current.layer_fd() {
                carrick_vfs::vfs::rootfs::DescriptionHostFd::Mutable(upper) => {
                    apply(upper).map(Some)
                }
                carrick_vfs::vfs::rootfs::DescriptionHostFd::ImmutableLower(_) => Err(LINUX_EBADF),
            };
        };
        // 2. Copy the name up, open the copy and verify it is the held file.
        //    A name that no longer leads to the held file is a counted,
        //    named refusal (`HeldLowerRefusal`), never a write elsewhere.
        use super::state::HeldLowerRefusal;
        let refuse = |reason| {
            self.fs.held_lower_refusals.record(reason, &path);
            LINUX_EROFS
        };
        self.fs
            .rootfs_vfs
            .copy_up_for_metadata(&path)
            .map_err(|errno| {
                if errno == LINUX_ENOENT {
                    refuse(HeldLowerRefusal::NameGone)
                } else {
                    errno
                }
            })?;
        let (upper, _, _, source) = self
            .fs
            .rootfs_vfs
            .dentry_fast_open(&path, false)
            .map_err(|_| refuse(HeldLowerRefusal::NameGone))?;
        if source != carrick_guest_mem::PrivateFileSource::Mutable {
            return Err(refuse(HeldLowerRefusal::NotWritable));
        }
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `upper` is a live owned descriptor; `st` a valid out-param.
        if unsafe { libc::fstat(std::os::fd::AsRawFd::as_raw_fd(&upper), &mut st) } != 0 {
            return Err(refuse(HeldLowerRefusal::NameReplaced));
        }
        let upper_identity = carrick_vfs::InodeIdentity::new(st.st_dev as u64, st.st_ino as u64);
        if self
            .fs
            .rootfs_vfs
            .guest_ino_for_host(upper_identity.dev, upper_identity.ino)
            != Some(held_guest_ino)
        {
            return Err(refuse(HeldLowerRefusal::NameReplaced));
        }
        // 3. Mutate the verified inode through its descriptor (a rename or
        //    replace of the name from here on cannot redirect it).
        #[cfg(test)]
        super::test_pause::HELD_LOWER_VERIFIED.pause();
        // SAFETY: `source` is the layer `dentry_fast_open` reported for this
        // very descriptor `upper`, checked to be `Mutable` above (a lower
        // opener tag returned `NotWritable` before reaching here).
        let writable = unsafe {
            carrick_vfs::vfs::rootfs::DescriptionHostFd::classify(
                std::os::fd::AsFd::as_fd(&upper),
                carrick_guest_mem::PrivateFileSource::Mutable,
            )
        };
        let carrick_vfs::vfs::rootfs::DescriptionHostFd::Mutable(writable) = writable else {
            return Err(refuse(HeldLowerRefusal::NotWritable));
        };
        let result = apply(writable)?;
        // 4. Publish onto the description, unless another call already did.
        if let Some(mut open) = crate::kernel::FileDescription::write_for_io(description)
            && let OpenDescription::HostFile { host_fd, base, .. } = &mut *open
            && host_fd.same_owner(&held)
        {
            // Invalidate the lower inode's cached record while its
            // descriptor is still the description's: the invalidation
            // identifies the inode by fstat-ing it.
            self.invalidate_dentry_host_fd(host_fd.raw());
            *host_fd = host_fd.retarget_to_upper(upper, upper_identity);
            base.set_inode(upper_identity);
            base.set_guest_ino(held_guest_ino);
        }
        Ok(Some(result))
    }

    /// `chmod` of an open description: the `fchmod` body, shared by the
    /// syscall and a ring task's staged
    /// [`carrick_core_abi::host_file::HostFileOp::Fchmod`] (`context` as
    /// [`Self::chmod_path`]'s; `target_tid` is the dnotify signal target).
    /// The caller has refused an O_PATH description. A description with no
    /// file behind it accepts the call.
    pub(in crate::dispatch) fn chmod_description(
        &self,
        context: Option<&crate::kernel::KernelContext>,
        target_tid: Option<crate::thread::ThreadId>,
        description: &Arc<crate::kernel::FileDescription>,
        mode: u64,
    ) -> DispatchOutcome {
        let mode = (mode & 0o7777) as u32;
        // Resolve the description to its path and route through the
        // backend's set_mode, so the guest-visible mode lands in the carrick
        // mode xattr (what fstat reports) — not just the real fd's mode,
        // which could be the forced-owner-accessible value. Previously this
        // called libc::fchmod directly, so fstat kept reporting the stale
        // creation-time mode.
        let (path, held_lower) =
            match crate::kernel::FileDescription::inspect(description).as_deref() {
                Some(OpenDescription::HostFile {
                    metadata, host_fd, ..
                }) => (
                    metadata.path.to_string_lossy().into_owned(),
                    host_fd.is_immutable_lower(),
                ),
                Some(
                    OpenDescription::File { metadata, .. }
                    | OpenDescription::Directory { metadata, .. },
                ) => (metadata.path.to_string_lossy().into_owned(), false),
                _ => return DispatchOutcome::Returned { value: 0 },
            };
        if self.mutation_path_needs_task(context, &path) {
            return DispatchOutcome::errno(carrick_abi::LINUX_ENOSYS);
        }
        if let Some(errno) = self.chmod_permission_errno(&path) {
            return DispatchOutcome::errno(errno);
        }
        let mode = self.maybe_clear_setgid(&path, mode);
        if held_lower && self.fs.vfs_mounts.resolve(&path).is_none() {
            // A description of the immutable cached lower (#3963): the mode
            // lands on the verified copy of the HELD file, never on the
            // name or on the shared image-layer cache file this fd names.
            let result = self
                .with_held_lower_copied_up(description, |upper| {
                    self.fs.rootfs_vfs.fset_mode(upper, mode)
                })
                .and_then(|bound| match bound {
                    Some(()) => Ok(()),
                    None => self
                        .fs
                        .rootfs_vfs
                        .set_mode(&path, mode)
                        .or_else(backend_errno),
                });
            if let Err(errno) = result {
                return DispatchOutcome::errno(errno);
            }
        } else if let Some(m) = self.fs.vfs_mounts.resolve(&path) {
            if let Err(errno) = m.vfs.chmod(&m.full_path, mode) {
                return DispatchOutcome::errno(errno);
            }
        } else {
            let _ = self.fs.rootfs_vfs.set_mode(&path, mode);
        }
        // Refresh THIS description's cached metadata so a subsequent fstat
        // on it sees the new mode. A Directory/File fstat reads the cached
        // metadata (only HostFile re-reads the live xattr), so without this
        // an fchmod(dirfd)+fstat(dirfd) reported the stale open-time mode
        // (LTP fchmod04/05). metadata.mode holds the permission bits; the
        // type comes from `kind`.
        if let Some(mut open) = crate::kernel::FileDescription::write_for_io(description) {
            match &mut *open {
                OpenDescription::Directory { metadata, .. } => {
                    metadata.mode = mode;
                }
                OpenDescription::File { metadata, base, .. } => {
                    metadata.mode = mode;
                    base.update_exec_source_mode(mode);
                }
                OpenDescription::HostFile {
                    host_fd, metadata, ..
                } => {
                    // A held lower's mode already landed on its verified
                    // copy above (#3963).
                    if !held_lower
                        && let carrick_vfs::vfs::rootfs::DescriptionHostFd::Mutable(writable) =
                            host_fd.layer_fd()
                        // Strict (#3963): a refused mode write is the
                        // host's errno, never a success with the mode lost.
                        && let Err(errno) = self.fs.rootfs_vfs.fset_mode(writable, mode)
                    {
                        return DispatchOutcome::errno(errno);
                    }
                    metadata.mode = mode;
                }
                _ => {}
            }
        }
        // IN_ATTRIB: chmod is a metadata change.
        self.notify_attrib(context, target_tid, &path);
        DispatchOutcome::Returned { value: 0 }
    }

    /// `chown` of a path: the `fchownat` body for a non-empty path, shared
    /// by the syscall and a ring task's staged
    /// [`carrick_core_abi::host_file::HostFileOp::Fchownat`] (`context` as
    /// [`Self::chmod_path`]'s).
    pub(in crate::dispatch) fn chown_path(
        &self,
        context: Option<&crate::kernel::KernelContext>,
        dirfd: u64,
        path: &str,
        uid: Option<carrick_abi::NsUid>,
        gid: Option<carrick_abi::NsGid>,
        nofollow: bool,
    ) -> Result<DispatchOutcome, DispatchError> {
        if path.is_empty() {
            return Ok(DispatchOutcome::errno(LINUX_ENOENT));
        }
        let resolved = self.resolve_at_path(dirfd, path)?;
        if self.mutation_path_needs_task(context, &resolved) {
            return Ok(DispatchOutcome::errno(carrick_abi::LINUX_ENOSYS));
        }
        if let Some(m) = self.fs.vfs_mounts.resolve(&resolved) {
            let lookup = if nofollow {
                m.vfs.lookup_nofollow(&m.full_path)
            } else {
                m.vfs.lookup(&m.full_path)
            };
            let owner = match lookup {
                Ok(metadata) => (
                    carrick_abi::NsUid::new(metadata.uid),
                    carrick_abi::NsGid::new(metadata.gid),
                ),
                Err(errno) => return Ok(DispatchOutcome::errno(errno)),
            };
            if let Some(errno) = self.chown_permission_errno(Some(owner), uid, gid) {
                return Ok(DispatchOutcome::errno(errno));
            }
            return match m.vfs.chown(&m.full_path, uid, gid, nofollow) {
                Ok(()) => {
                    self.clear_setid_on_chown(&resolved);
                    Ok(DispatchOutcome::Returned { value: 0 })
                }
                Err(errno) => Ok(DispatchOutcome::errno(errno)),
            };
        }
        // Layered presence check: overlay first (tombstones become ENOENT),
        // synthetic /proc and /sys are no-op success, rootfs is no-op
        // success (tmpfs semantics). Record the guest-visible owner on the
        // backend (durably, via xattr on --fs host) so a later stat reports it.
        let lookup = if nofollow {
            self.layered_lstat(&resolved).map(|_| ())
        } else {
            self.layered_metadata(&resolved).map(|_| ())
        };
        match lookup {
            Ok(()) => {
                let target_path = if nofollow {
                    resolved.clone()
                } else {
                    self.canonicalize_following(&resolved)
                        .unwrap_or_else(|_| resolved.clone())
                };
                let owner = self.fs.rootfs_vfs.overlay.get_owner(&target_path);
                if let Some(errno) = self.chown_permission_errno(owner, uid, gid) {
                    return Ok(DispatchOutcome::errno(errno));
                }
                if let Err(carrick_vfs::fs_backend::BackendError::Host(errno)) =
                    self.fs.rootfs_vfs.set_owner(&target_path, uid, gid)
                {
                    return Ok(DispatchOutcome::errno(errno));
                }
                self.clear_setid_on_chown(&target_path);
                Ok(DispatchOutcome::Returned { value: 0 })
            }
            Err(errno) => {
                if self.is_task_synthetic_path(context, &resolved)? {
                    Ok(DispatchOutcome::Returned { value: 0 })
                } else {
                    Ok(DispatchOutcome::errno(errno))
                }
            }
        }
    }

    define_syscall! {
        fn fchmod(this, cx, fd: Fd, mode: u64) {
            let fd: Fd = fd;
            if !this.fd_is_valid(fd.0) {
                return Ok(DispatchOutcome::errno(LINUX_EBADF));
            }
            // An O_PATH descriptor is not open for I/O (open13 → EBADF).
            if this.fd_is_o_path(fd.0) {
                return Ok(DispatchOutcome::errno(LINUX_EBADF));
            }
            Ok(match this.open_file(fd.0) {
                Some(of) => this.chmod_description(
                    Some(cx.kernel),
                    Some(cx.tid()),
                    &of.description,
                    mode,
                ),
                None => DispatchOutcome::Returned { value: 0 },
            })
        }

        fn fchown(this, cx, fd: Fd, owner: u64, group: u64) {
            let fd: Fd = fd;
            if !this.fd_is_valid(fd.0) {
                return Ok(DispatchOutcome::errno(LINUX_EBADF));
            }
            // An O_PATH descriptor is not open for I/O (open13 → EBADF).
            if this.fd_is_o_path(fd.0) {
                return Ok(DispatchOutcome::errno(LINUX_EBADF));
            }
            let uid = Self::chown_uid_arg(owner);
            let gid = Self::chown_gid_arg(group);
            Ok(this.fchown_by_fd(cx.kernel, fd.0, uid, gid))
        }

        fn fchownat(this, cx, dirfd: u64, pathname: GuestPtr, owner: u64, group: u64, flags: u64) {
            let pathname = pathname.0;
            let Some(at_flags) = carrick_abi::LinuxAtFlags::from_bits(flags) else {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            };
            if at_flags.bits() & !(LINUX_AT_SYMLINK_NOFOLLOW | LINUX_AT_EMPTY_PATH) != 0 {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            }
            let path = read_guest_c_string(&*cx.memory, pathname)?;
            if path.is_empty() {
                if !at_flags.contains(carrick_abi::LinuxAtFlags::EMPTY_PATH) {
                    return Ok(DispatchOutcome::errno(LINUX_ENOENT));
                }
                if dirfd == LINUX_AT_FDCWD {
                    return Ok(DispatchOutcome::Returned { value: 0 });
                }
                if !this.fd_is_valid(dirfd as i32) {
                    return Ok(DispatchOutcome::errno(LINUX_EBADF));
                }
                // AT_EMPTY_PATH operates on the fd ITSELF — record the owner like
                // fchown (was a silent no-op success that never set_owner'd).
                let uid = Self::chown_uid_arg(owner);
                let gid = Self::chown_gid_arg(group);
                return Ok(this.fchown_by_fd(cx.kernel, dirfd as i32, uid, gid));
            }
            let nofollow = at_flags.contains(carrick_abi::LinuxAtFlags::SYMLINK_NOFOLLOW);
            this.chown_path(
                Some(cx.kernel),
                dirfd,
                &path,
                Self::chown_uid_arg(owner),
                Self::chown_gid_arg(group),
                nofollow,
            )
        }

        fn fchmodat(this, cx, dirfd: u64, pathname: GuestPtr, mode: u64, flags: u64) {
            // The fchmodat syscall (nr 53) is SYSCALL_DEFINE3 in Linux: it takes
            // only (dirfd, path, mode) and IGNORES the 4th register. glibc's
            // AT_SYMLINK_NOFOLLOW path still leaves the flag in that register —
            // `apt-get update` issues fchmodat(AT_FDCWD, path, 0644, 0x100) on
            // every downloaded index — and the real kernel silently ignores it.
            // Rejecting non-zero flags here made every apt download chmod fail
            // ("chmod 0644 of file … failed - 201::URIDone"). Only fchmodat2 (452)
            // validates the flags.
            let _ = flags;
            let path = read_guest_c_string(&*cx.memory, pathname.0)?;
            this.chmod_path(Some(cx.kernel), dirfd, &path, mode, false)
        }

        fn fchmodat2(this, cx, dirfd: u64, pathname: GuestPtr, mode: u64, flags: u64) {
            // fchmodat2 (nr 452) carries a REAL flags argument: only
            // AT_SYMLINK_NOFOLLOW is valid (fchmodat2_02 passes -1 → EINVAL).
            if flags & !LINUX_AT_SYMLINK_NOFOLLOW != 0 {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            }
            let path = read_guest_c_string(&*cx.memory, pathname.0)?;
            this.chmod_path(
                Some(cx.kernel),
                dirfd,
                &path,
                mode,
                flags & LINUX_AT_SYMLINK_NOFOLLOW != 0,
            )
        }

        fn utimensat(this, cx, dirfd: u64, pathname: GuestPtr, times: GuestPtr, flags: u64) {
            let pathname = pathname.0;
            let times = times.0;
            let memory = &*cx.memory;
            if flags & !LINUX_AT_SYMLINK_NOFOLLOW != 0 {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            }
            // `times == NULL` means "set both to now"; otherwise read the two
            // timespecs and resolve UTIME_NOW/UTIME_OMIT into concrete
            // (sec, nsec) pairs or `None` (omit) for the backend.
            #[allow(clippy::type_complexity)]
            let (atime_set, mtime_set): (Option<(i64, i64)>, Option<(i64, i64)>);
            let clock = Arc::clone(cx.kernel.task().container().clock());
            if times != 0 {
                let atime = read_timespec(memory, times)?;
                let mtime_address = times
                    .checked_add(core::mem::size_of::<LinuxTimespec>() as u64)
                    .ok_or(DispatchError::LengthTooLarge(times))?;
                let mtime = read_timespec(memory, mtime_address)?;
                if !linux_utimensat_timespec_is_valid(atime)
                    || !linux_utimensat_timespec_is_valid(mtime)
                {
                    return Ok(DispatchOutcome::errno(LINUX_EINVAL));
                }
                atime_set = resolve_utimensat_timespec(&clock, atime);
                mtime_set = resolve_utimensat_timespec(&clock, mtime);
            } else {
                // NULL → set both to the current wall-clock time.
                let now = now_realtime_timespec(&clock);
                atime_set = Some(now);
                mtime_set = Some(now);
            }

            if pathname == 0 {
                // `futimens(fd, times)` lowers to `utimensat(fd, NULL, times, 0)`
                // in musl/glibc: set the times of the *open fd itself*. (This is
                // distinct from the AT_EMPTY_PATH form, which carries an empty —
                // not NULL — path.)
                if dirfd == LINUX_AT_FDCWD {
                    return Ok(DispatchOutcome::errno(LINUX_EFAULT));
                }
                if atime_set.is_none() && mtime_set.is_none() {
                    // Both UTIME_OMIT: nothing to persist; just validate the fd.
                    if !this.fd_is_valid(dirfd as i32) {
                        return Ok(DispatchOutcome::errno(LINUX_EBADF));
                    }
                    return Ok(DispatchOutcome::Returned { value: 0 });
                }
                return Ok(this.set_fd_times(cx.kernel, dirfd as i32, atime_set, mtime_set));
            }

            let path = read_guest_c_string(memory, pathname)?;
            this.set_path_times(Some(cx.kernel), dirfd, &path, atime_set, mtime_set, flags)
        }
    }

    pub(in crate::dispatch) fn set_path_times(
        &self,
        context: Option<&crate::kernel::KernelContext>,
        dirfd: u64,
        path: &str,
        atime_set: Option<(i64, i64)>,
        mtime_set: Option<(i64, i64)>,
        flags: u64,
    ) -> Result<DispatchOutcome, DispatchError> {
        let this = self;
        let nofollow = carrick_abi::LinuxAtFlags::from_bits_retain(flags)
            .contains(carrick_abi::LinuxAtFlags::SYMLINK_NOFOLLOW);
        if path.is_empty() {
            return Ok(DispatchOutcome::errno(LINUX_ENOENT));
        }
        let path = match this.resolve_at_path(dirfd, path) {
            Ok(path) => path,
            Err(errno) => {
                crate::probes::fs_op("utimensat:resolve_err", path, errno.get());
                return Ok(DispatchOutcome::errno(errno));
            }
        };
        // Without AT_SYMLINK_NOFOLLOW, utime()/utimensat FOLLOWS a trailing
        // symlink to its target and updates THAT file's times: a dangling
        // target is ENOENT and a symlink cycle is ELOOP (utime07). Only when
        // the final component is genuinely a symlink — plain paths and
        // synthetic /proc entries are left untouched for the checks below,
        // and resolve_at_path already leaves the final component unfollowed.
        let path = if !nofollow
            && matches!(
                this.layered_lstat(&path),
                Ok(md) if md.kind == RootFsEntryKind::Symlink
            ) {
            match this.canonicalize_following(&path) {
                Ok(resolved) => resolved,
                Err(errno) => {
                    crate::probes::fs_op("utimensat:follow_err", &path, errno.get());
                    return Ok(DispatchOutcome::errno(errno));
                }
            }
        } else {
            path
        };
        if this.mutation_path_needs_task(context, &path) {
            return Ok(DispatchOutcome::errno(carrick_abi::LINUX_ENOSYS));
        }
        let exists = if nofollow {
            this.layered_lstat(&path).map(|_| ())
        } else {
            this.layered_metadata(&path).map(|_| ())
        };
        match exists {
            Ok(_) => {}
            Err(errno) => {
                if let Some(context) = context
                    && this.is_synthetic_virtual_path(context, &path)?
                {
                    return Ok(DispatchOutcome::Returned { value: 0 });
                }
                crate::probes::fs_op("utimensat:meta_err", &path, errno.get());
                return Ok(DispatchOutcome::errno(errno));
            }
        }
        if atime_set.is_none() && mtime_set.is_none() {
            // Both UTIME_OMIT: nothing to persist.
            return Ok(DispatchOutcome::Returned { value: 0 });
        }
        if let Some(m) = this.fs.vfs_mounts.resolve(&path) {
            return match m
                .vfs
                .set_times(&m.full_path, atime_set, mtime_set, nofollow)
            {
                Ok(()) => {
                    this.fs.rootfs_vfs.notify_inode_changed(&path, None);
                    Ok(DispatchOutcome::Returned { value: 0 })
                }
                Err(errno) => Ok(DispatchOutcome::errno(errno)),
            };
        }
        // Persist atime/mtime to the materialised host file (disk-backed
        // overlay). A subsequent stat reads real disk metadata via
        // real_stat and will report the set mtime. MemoryBackend returns
        // Unsupported; accept as a no-op so in-memory guests don't fail.
        match this
            .fs
            .rootfs_vfs
            .set_times(&path, atime_set, mtime_set, nofollow)
        {
            Ok(()) => Ok(DispatchOutcome::Returned { value: 0 }),
            Err(carrick_vfs::fs_backend::BackendError::Unsupported) => {
                Ok(DispatchOutcome::Returned { value: 0 })
            }
            // Best-effort timestamps: a successful set above persists real
            // mtime (apt's pkgcache x-ref relies on that), but a FAILURE to
            // set times must NOT abort the caller. Linux tools like dpkg treat
            // utimensat failure on a file they just wrote as fatal ("error
            // setting timestamps … Read-only file system"); returning EROFS
            // there breaks `dpkg --unpack` of any package with shared libs.
            // The file content is already correct; timestamps are cosmetic.
            Err(e) => {
                crate::probes::fs_op("utimensat:set_times_err_besteffort", &path, 0);
                let _ = e;
                Ok(DispatchOutcome::Returned { value: 0 })
            }
        }
    }
}

/// What a path metadata setter's backend error answers: its own errno, success
/// for a backend that keeps no such metadata (`Unsupported`, as the path
/// calls answer), or `EROFS`.
fn backend_errno(err: carrick_vfs::fs_backend::BackendError) -> Result<(), LinuxErrno> {
    match err {
        carrick_vfs::fs_backend::BackendError::Unsupported => Ok(()),
        carrick_vfs::fs_backend::BackendError::Host(errno)
        | carrick_vfs::fs_backend::BackendError::Namespace(errno) => Err(errno),
        _ => Err(LINUX_EROFS),
    }
}
