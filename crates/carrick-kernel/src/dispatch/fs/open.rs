//! Path-opening and memfd syscall handlers and helpers:
//! `openat`, `openat2`, `memfd_create`, `memfd_secret`, `open_at_path`,
//! `open_at_path_string`, `try_vfs_open`, `try_open_trusted_dir`,
//! `try_dentry_fast_open`, `try_trusted_dirfd_openat`,
//! `try_immutable_lower_absolute_open`, and `openat2_*` validation checks.
//! Split out of `dispatch/fs.rs` (WS-F3) as `impl SyscallDispatcher` methods.

use super::*;
use crate::compat::CompatReporter;
use crate::dispatch::fd_table::{
    FileContents, HostFdRef, HostWriteKind, TrustedAnchor, TrustedHostDir,
};
use parking_lot::RwLock;
use std::path::Path;
use std::sync::Arc;

/// Whether the `--fs host` trusted-dirfd fast lane is armed. Default ON;
/// `CARRICK_FS_TRUSTED_LANE=0` is the exact escape hatch (AGENTS.md: new work
/// ships on, with one switch that restores the historical path for
/// bisection). Read once per process.
fn trusted_fs_lane_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| {
        ::std::env::var_os("CARRICK_FS_TRUSTED_LANE").as_deref() != Some(std::ffi::OsStr::new("0"))
    })
}

/// Consolidated path, dirfd, flags, and mode arguments for `openat(2)` / `openat2(2)`.
#[derive(::core::clone::Clone, ::core::marker::Copy, ::core::fmt::Debug)]
pub struct OpenAtArgs<'a> {
    pub dirfd: u64,
    pub path: &'a str,
    pub flags: u64,
    pub mode: u64,
}

/// The caller an open serves: where its new descriptor goes, and whose task
/// answers what only a task can (caller-relative synthetic views, the pid in
/// notification events, a FIFO open that waits for its peer). Both callers
/// run the one open implementation, [`FsView::open_with_sink`].
pub(in crate::dispatch) enum OpenSink<'s> {
    /// A host task: the descriptor lands in its host fd table, in the lowest
    /// free slot, reserved before the walk.
    Task {
        context: &'s crate::kernel::KernelContext,
        registry: Option<&'s crate::thread::ThreadRegistry>,
        reservation: Option<crate::kernel::objects::FileSlotReservation>,
    },
    /// A ring-owned (native) process: the descriptor lands only in its own
    /// ring table. No host fd table is consulted, reserved or written.
    Native(&'s mut crate::dispatch::native_files::NativeOpenSink),
}

/// The descriptor an open installed, in the table of the caller it was
/// installed for. A ring number is never a host fd table slot, so only a
/// `Host` number may reach the host-table code that follows an install.
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
)]
pub(in crate::dispatch) enum InstalledFd {
    /// A slot of the calling host task's fd table.
    Host(i32),
    /// A descriptor of a native caller's ring table.
    Ring(carrick_el1_abi::ipc::fd::Fd),
}

impl InstalledFd {
    /// The open's guest return value.
    pub(in crate::dispatch) fn outcome(self) -> DispatchOutcome {
        match self {
            Self::Host(fd) => DispatchOutcome::returned_i32(fd),
            Self::Ring(fd) => DispatchOutcome::returned_i32(fd.0),
        }
    }
}

impl OpenSink<'_> {
    /// The calling host task's context; `None` for a native caller.
    pub(in crate::dispatch) fn context(&self) -> Option<&crate::kernel::KernelContext> {
        match self {
            Self::Task { context, .. } => Some(context),
            Self::Native(_) => None,
        }
    }

    /// The host task's reserved slot, for the host-table fast lanes. A
    /// native caller has none: it takes the resolving path those lanes are
    /// exact shortcuts of.
    pub(in crate::dispatch) fn task_reservation(
        &mut self,
    ) -> Option<&mut Option<crate::kernel::objects::FileSlotReservation>> {
        match self {
            Self::Task { reservation, .. } => Some(reservation),
            Self::Native(_) => None,
        }
    }

    /// For a native caller, mark the open refused (the ring answers a
    /// counted ENOSYS) and return the outcome that ends the walk. `None`
    /// for a host task, which this point serves.
    pub(in crate::dispatch) fn refuse_native(&mut self) -> Option<DispatchOutcome> {
        match self {
            Self::Task { .. } => None,
            Self::Native(native) => Some(native.refuse()),
        }
    }
}

impl<'a> FsView<'a> {
    /// Install `open_file` as the open's new descriptor in the caller's own
    /// table.
    pub(in crate::dispatch) fn install_opened(
        &self,
        sink: &mut OpenSink<'_>,
        open_file: crate::dispatch::fd_table::OpenFile,
    ) -> Result<InstalledFd, LinuxErrno> {
        match sink {
            OpenSink::Task { reservation, .. } => self
                .install_admitted_open_file(reservation, open_file)
                .map(InstalledFd::Host),
            OpenSink::Native(native) => native.install(self, open_file).map(InstalledFd::Ring),
        }
    }

    /// The only place a regular file enters the EL1 zone: right after
    /// open(2) installed its new description. A description that does not
    /// enter here (ineligible, or the zone is full) or that is demoted later
    /// stays on the host path for its whole life; only a new open may put
    /// the file back in the zone.
    pub(in crate::dispatch) fn enter_zone_at_open(&self, outcome: &DispatchOutcome) {
        if let DispatchOutcome::Returned { value, .. } = *outcome {
            let fd = value as i32;
            if fd >= 0 {
                self.require_close_effects_for_open_fd(fd);
                if let Some(open_file) = self.open_file(fd) {
                    let _ = crate::el1_delegation::enter_zone_at_open(
                        &open_file,
                        self.captured_file_table().id(),
                        fd,
                        self.fs,
                        Some(&self.task_rlimits()),
                        Some(self.delegation_policy()),
                    );
                }
            }
        }
    }

    fn open_at_path<M: CurrentMmMemory>(
        &self,
        cx: &mut SyscallCtx<'_, M>,
        dirfd: u64,
        pathname: u64,
        flags: u64,
        mode: u64,
    ) -> Result<DispatchOutcome, DispatchError> {
        let path = read_guest_c_string(&*cx.memory, pathname)?;
        let outcome = self.open_at_path_string(
            cx.kernel,
            cx.thread.as_ref().map(|thread| thread.registry),
            OpenAtArgs {
                dirfd,
                path: &path,
                flags,
                mode,
            },
            cx.reporter,
        )?;
        self.enter_zone_at_open(&outcome);
        Ok(outcome)
    }

    pub(in crate::dispatch) fn open_at_path_string(
        &self,
        context: &crate::kernel::KernelContext,
        registry: Option<&crate::thread::ThreadRegistry>,
        args: OpenAtArgs<'_>,
        reporter: &CompatReporter,
    ) -> Result<DispatchOutcome, DispatchError> {
        let mut sink = OpenSink::Task {
            context,
            registry,
            reservation: None,
        };
        self.open_with_sink(&mut sink, args, reporter)
    }

    /// `openat(2)` for either caller. A native caller is refused (exactly,
    /// before any side effect where one would follow) at each point that
    /// needs a host task: see [`OpenSink::refuse_native`].
    pub(in crate::dispatch) fn open_with_sink(
        &self,
        sink: &mut OpenSink<'_>,
        args: OpenAtArgs<'_>,
        reporter: &CompatReporter,
    ) -> Result<DispatchOutcome, DispatchError> {
        let OpenAtArgs {
            dirfd,
            path,
            flags,
            mode,
        } = args;
        let access = flags & LINUX_O_ACCMODE;
        if access != LINUX_O_RDONLY && access != LINUX_O_WRONLY && access != LINUX_O_RDWR {
            return Ok(DispatchOutcome::errno(LINUX_EINVAL));
        }
        let writable_request = access == LINUX_O_WRONLY || access == LINUX_O_RDWR;
        // Parse the open flags once; `flags` (raw u64) is still used below where
        // the access-mode bits or a raw mask (e.g. `flags & !O_CLOEXEC`) is needed.
        let open_flags = LinuxOpenFlags::from_bits_retain(flags);
        let want_create = open_flags.contains(LinuxOpenFlags::CREAT);
        let want_excl = open_flags.contains(LinuxOpenFlags::EXCL);
        let want_trunc = open_flags.contains(LinuxOpenFlags::TRUNC);
        match sink {
            OpenSink::Task { reservation, .. } => {
                *reservation = Some(match self.reserve_slot_at_or_above(0) {
                    Ok(res) => res,
                    Err(errno) => return Ok(DispatchOutcome::errno(errno)),
                });
            }
            // Watcher events (inotify, fanotify, dnotify) are not emitted
            // for native callers; see the follow-up. A read-only native open
            // is served without them, as the venue always served it. A
            // write, create or truncate open of a watched path is refused
            // once the path is resolved, before its side effect (below);
            // an O_TMPFILE path is not resolved first, so it is refused
            // while any watch exists.
            OpenSink::Native(native)
                if open_flags.contains(LinuxOpenFlags::TMPFILE)
                    && (!self.fs.inotify_registry.is_empty()
                        || !self.fs.fanotify_registry.is_empty()
                        || !self.fs.dnotify_registry.lock().is_empty()) =>
            {
                return Ok(native.refuse());
            }
            OpenSink::Native(_) => {}
        }

        // O_TMPFILE: `pathname` names a directory; the result is an unnamed,
        // writable regular file. It's never linked anywhere — exactly the
        // "unlinked temp file" semantics tmpfile(3)/build tools rely on.
        // Requires write access (the kernel rejects O_RDONLY|O_TMPFILE with
        // EINVAL). (linkat(AT_EMPTY_PATH) to later materialize it is a separate
        // follow-up.)
        //
        // Back it with a REAL anonymous host fd when the backend can give us one
        // (--fs host: mkstemp + immediate unlink). A real kernel fd is shared by
        // fork(2) AND inherited across exec(2), so a forked+exec'd child's write
        // reaches the PARENT's read — which is what test_faulthandler's
        // tempfile.TemporaryFile()-to-a-subprocess pattern needs. An in-memory
        // File is PER-PROCESS (copied, not shared, across fork) so the child's
        // write never reached the parent → FAIL. MemoryBackend has no kernel fd
        // (open_anon_fd → None) and keeps the in-memory File fallback.
        if open_flags.contains(LinuxOpenFlags::TMPFILE) {
            if !writable_request {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            }
            let creds = self.cred_snapshot();
            let create_mode = (mode as u32 & 0o7777) & !(creds.umask & 0o777);
            if let Some(anon_fds) = self.fs.rootfs_vfs.overlay.open_anon_fd(create_mode) {
                use std::os::fd::AsRawFd;
                crate::dispatch::net::set_host_nonblocking(anon_fds.fd.as_raw_fd());
                let (host_fd_ref, inode) = HostFdRef::adopt_anon_with_identity(
                    anon_fds,
                    carrick_guest_mem::PrivateFileSource::Mutable,
                );
                if let Some(inode) = inode {
                    self.fs.reset_host_sparse_extents_for_inode(inode, 0);
                }
                let mut base = OpenDescriptionBase::new(flags & !LINUX_O_CLOEXEC);
                if let Some(inode) = inode {
                    base = base.with_inode(inode);
                }
                let description = OpenDescription::HostFile {
                    host_fd: host_fd_ref,
                    metadata: RootFsMetadata {
                        path: Path::new("/__carrick_o_tmpfile").to_path_buf(),
                        kind: RootFsEntryKind::File,
                        mode: create_mode,
                        size: 0,
                    },
                    base,
                    writable: true,
                };
                let status = flags & !LINUX_O_CLOEXEC;
                let open_file =
                    crate::dispatch::fd_table::OpenFile::from_open_description_with_status_flags(
                        Arc::new(RwLock::new(description)),
                        status,
                        linux_fd_flags_from_open_flags(flags),
                    );
                return Ok(match self.install_opened(sink, open_file) {
                    Ok(installed) => installed.outcome(),
                    Err(e) => DispatchOutcome::errno(e),
                });
            }
            let description = OpenDescription::File {
                path: "/__carrick_o_tmpfile".to_string(),
                metadata: RootFsMetadata {
                    path: Path::new("/__carrick_o_tmpfile").to_path_buf(),
                    kind: RootFsEntryKind::File,
                    mode: create_mode,
                    size: 0,
                },
                contents: FileContents::dense(Vec::new()),
                offset: 0,
                base: OpenDescriptionBase::new(flags & !LINUX_O_CLOEXEC),
                writable: true,
            };
            let status = flags & !LINUX_O_CLOEXEC;
            let open_file =
                crate::dispatch::fd_table::OpenFile::from_open_description_with_status_flags(
                    Arc::new(RwLock::new(description)),
                    status,
                    linux_fd_flags_from_open_flags(flags),
                );
            return Ok(match self.install_opened(sink, open_file) {
                Ok(installed) => installed.outcome(),
                Err(e) => DispatchOutcome::errno(e),
            });
        }

        if false {
            drop(self.proc.lock());
        }

        let lookup = self.lookup_path(
            dirfd,
            path,
            carrick_abi::LinuxAtFlags::empty(),
            LookupIntent::Open {
                open_flags,
                access,
                writable_request,
                flags,
                reporter,
                sink: &mut *sink,
            },
        )?;
        let _ = lookup.fast_path();
        let path = match lookup.target {
            LookupTarget::OpenOutcome(outcome) => return Ok(outcome),
            LookupTarget::OwnerBusy(busy) => return Ok(busy.into_owner_wait()),
            LookupTarget::Resolved(path) => path,
            LookupTarget::Stat(_) => lookup.resolved_path,
        };
        // A native caller's create, truncate or write of a watched path
        // would owe events it does not raise (see the admission above).
        if let OpenSink::Native(native) = sink
            && (writable_request || want_create || want_trunc)
            && self.watches_cover(&path)
        {
            return Ok(native.refuse());
        }

        // VFS-mount routing. DevVfs serves /dev/*, ProcVfs serves
        // /proc/*, SysVfs serves /sys/*. The dispatcher converts each
        // VfsHandle variant into the matching OpenDescription, then
        // falls back to the legacy synthetic-then-overlay-then-rootfs
        // chain for any path no mount claims (or that the mount
        // returns ENOSYS for).
        // O_CREAT mode for a mount-served file: the requested bits masked by the
        // guest umask (the kernel applies `mode & ~umask`). Threaded into the
        // mount's open so e.g. glibc sem_open's `open(/dev/shm/sem.X, O_CREAT,
        // 0600)` materialises a 0600 node — without it the bind mount created
        // the file with mode 0, and a later O_RDWR reopen (multiprocessing
        // SemLock._rebuild in a forkserver child) hit EACCES.
        let vfs_create_mode = if want_create {
            (mode as u32 & 0o7777) & !(self.cred_snapshot().umask & 0o777)
        } else {
            0
        };
        // A write-intent open (O_CREAT or write access) of an OVERRIDABLE
        // single-file injection (/etc/services, /etc/resolv.conf) DETACHES the
        // injection: the read-only synthetic mount would otherwise EACCES on the
        // write. Record the override, then let the open fall through to the
        // writable overlay (after override_path, `resolve` returns None so
        // `try_vfs_open` no longer claims the path).
        if (writable_request || want_create)
            && let Some(m) = self.fs.vfs_mounts.resolve(&path)
            && m.vfs.overridable()
        {
            self.fs.vfs_mounts.override_path(&path);
        }
        // For inotify, note whether a VFS-mounted (bind/dev/proc) path already
        // existed before the open, so a created child emits IN_CREATE (not just
        // IN_OPEN). Only when something is watched, to avoid a wasted lookup.
        let vfs_preexisted = if want_create && !self.fs.inotify_registry.is_empty() {
            self.path_exists(&path)
        } else {
            true
        };
        // `--fs host` trusted-dirfd lane SEED: an O_DIRECTORY read-only open
        // outside every mount gets ONE contained openat + containment proof —
        // no eager per-child materialization, no double kind probe below —
        // and carries the trusted host dirfd the walk's dirfd-relative
        // recursion rides on. Gated on O_DIRECTORY so a regular-file open
        // never pays a wasted directory probe (fts/opendir walks always pass
        // it); gated on root because the DAC/O_NOATIME checks further down
        // are no-ops only for euid 0.
        if !want_create
            && !want_trunc
            && !writable_request
            && open_flags.contains(LinuxOpenFlags::DIRECTORY)
            && self.cred_snapshot().euid.is_root()
            && let Some(reservation) = sink.task_reservation()
            && let Some(outcome) = self.try_open_trusted_dir(&path, flags, reservation)
        {
            return Ok(outcome);
        }
        // Validate O_DIRECTORY before a mount can apply O_TRUNC/O_CREAT. Linux
        // rejects a non-directory without mutating it; checking only after
        // `try_vfs_open` had already truncated or created bind-mounted files.
        if open_flags.contains(LinuxOpenFlags::DIRECTORY) {
            match self.inotify_path_kind(&path) {
                Some(false) => return Ok(DispatchOutcome::errno(LINUX_ENOTDIR)),
                None if want_create => return Ok(DispatchOutcome::errno(LINUX_EINVAL)),
                _ => {}
            }
        }
        let vfs_outcome = self.try_vfs_open(sink, &path, access, flags, vfs_create_mode);
        match vfs_outcome {
            // A native caller's sink checked O_DIRECTORY before it installed
            // (see `NativeOpenSink::install`), and nothing below applies to
            // it: a native open raises no watcher events (see its admission
            // in `open_with_sink`).
            VfsOpenAttempt::Installed(ring @ InstalledFd::Ring(_)) => return Ok(ring.outcome()),
            VfsOpenAttempt::Installed(InstalledFd::Host(fd)) => {
                let Some(context) = sink.context() else {
                    return Ok(DispatchOutcome::returned_i32(fd));
                };
                // VFS mounts return before the overlay/rootfs O_DIRECTORY gate
                // below. Enforce it here too: GNU mv opens its destination with
                // O_PATH|O_DIRECTORY to decide whether to append the source
                // basename. Accepting a regular bind-mounted file made mv try
                // `dest/source` and left configure's conftest files stale.
                let directory_errno = if open_flags.contains(LinuxOpenFlags::DIRECTORY) {
                    match self.fd_stat_record(fd) {
                        Ok(record) if record.mode & LINUX_S_IFMT == LINUX_S_IFDIR => None,
                        Ok(_) => Some(LINUX_ENOTDIR),
                        Err(errno) => Some(errno),
                    }
                } else {
                    None
                };
                if let Some(errno) = directory_errno {
                    let removed = self
                        .captured_file_table()
                        .write_open_files(None)
                        .remove(&fd);
                    self.captured_file_table().write_fd_open_paths().remove(&fd);
                    if let Some(open_file) = removed {
                        self.release_hvpatch_classic_record_locks(context.task().key(), &open_file);
                        self.close_open_file_and_free_pty(&open_file);
                    }
                    self.note_fd_closed(fd);
                    if (0..3).contains(&fd) {
                        // Installation reused a deliberately closed stdio slot
                        // and cleared its marker. The rejected open must leave
                        // that slot closed, just as if no open had occurred.
                        self.captured_file_table().lock_closed_stdio()[fd as usize] = true;
                    }
                    return Ok(DispatchOutcome::errno(errno));
                }
                // inotify: a VFS-mount open bypasses the rootfs tail below, so
                // synthesize its events here. A freshly-created child is
                // IN_CREATE on the parent dir; every successful open is IN_OPEN
                // on the object. The fd's path is recorded by try_vfs_open's
                // install path already (host-backed) or below for read hooks.
                if !self.fs.inotify_registry.is_empty()
                    && !crate::fanotify::internal_open_in_progress()
                {
                    let is_dir = self.inotify_path_kind(&path).unwrap_or(false);
                    if want_create && !vfs_preexisted {
                        self.inotify_child(&path, carrick_abi::LINUX_IN_CREATE, is_dir);
                    }
                    self.fs
                        .inotify_registry
                        .notify_self(&path, carrick_abi::LINUX_IN_OPEN, is_dir);
                    // Ensure read/write/close hooks can recover this fd's path.
                    if self.lookup_recorded_fd_open_path(fd).is_none() {
                        self.record_fd_open_path(fd, path.clone());
                    }
                }
                // Same for fanotify. Kept as its own block (rather than folded
                // into the inotify one) because it must fire when a fanotify
                // mark exists and NO inotify watch does — the two registries
                // are independent, and sharing the `is_empty` guard would make
                // fanotify silently depend on an unrelated inotify watch.
                if !self.fs.fanotify_registry.is_empty()
                    && !crate::fanotify::internal_open_in_progress()
                {
                    self.fanotify_notify(context, &path, carrick_abi::LinuxFanotifyEvents::OPEN);
                    if self.lookup_recorded_fd_open_path(fd).is_none() {
                        self.record_fd_open_path(fd, path.clone());
                    }
                }
                return Ok(DispatchOutcome::returned_i32(fd));
            }
            VfsOpenAttempt::Errno(errno) => {
                return Ok(DispatchOutcome::errno(errno));
            }
            VfsOpenAttempt::OwnerBusy(busy) => return Ok(busy.into_owner_wait()),
            VfsOpenAttempt::FallThrough => {}
        }

        // DAC on open (--fs host, non-root): an existing file needs the
        // requested access (read unless O_WRONLY, write for O_WRONLY/O_RDWR)
        // plus search on every ancestor; creating a new file needs write+search
        // on the parent dir. Root bypasses (handled in dac_check).
        if let Some(errno) = self.dac_open_check(
            &path,
            access,
            want_create,
            want_trunc && !(want_create && want_excl),
        ) {
            return Ok(DispatchOutcome::errno(errno));
        }

        // O_NOATIME may only be requested by the file's owner (or a holder of
        // CAP_FOWNER, modeled with the other file capabilities as fsuid 0,
        // `dac_identity`). Linux's do_dentry_open rejects a non-owner with
        // EPERM (inode_owner_or_capable compares the fsuid). Only enforce
        // when the backing file exists and reports a real owner; a
        // not-yet-existent O_CREAT target has no owner to compare against.
        if open_flags.contains(LinuxOpenFlags::NOATIME) {
            let (fsuid, _) = self.dac_identity();
            if !fsuid.is_root()
                && let Some(real) = self.fs.rootfs_vfs.overlay.real_stat(&path, true)
                && real.uid != fsuid
            {
                return Ok(DispatchOutcome::errno(LINUX_EPERM));
            }
        }

        // FIFO (named pipe): Linux named FIFO open handshake.
        // A blocking open waits for peer presence (O_RDONLY waits for a writer,
        // O_WRONLY waits for a reader; O_RDWR never blocks).
        // Blocking is handled by parking on the level-triggered presence pipes in
        // fifo_beacon via WaitOnFds with the dispatcher lock released, and
        // re-dispatching openat on readiness. Signal interruption yields EINTR
        // or restarts under SA_RESTART.
        if self.fs.rootfs_vfs.overlay.may_have_fifo_nodes()
            && let Ok(md) = self.layered_metadata(&path)
            && md.kind == RootFsEntryKind::Fifo
        {
            // A FIFO open parks the opener for its peer and tracks its end
            // in the host's FIFO registry: a native caller's open needs the
            // owned carrier waiter first.
            if let Some(refused) = sink.refuse_native() {
                return Ok(refused);
            }
            // An existing FIFO + O_CREAT|O_EXCL must fail like the kernel.
            if want_create && want_excl {
                return Ok(DispatchOutcome::errno(LINUX_EEXIST));
            }
            // Linux O_ACCMODE is 0=RDONLY, 1=WRONLY, 2=RDWR.
            let access_idx = (access & LINUX_O_ACCMODE) as u32;
            let is_nonblock = open_flags.contains(LinuxOpenFlags::NONBLOCK);

            let id = self.fs.rootfs_vfs.overlay.fifo_identity(&path);
            let Some(id) = id else {
                return Ok(DispatchOutcome::errno(linux_errno::ENXIO));
            };

            let host_fd_opt = self
                .fs
                .rootfs_vfs
                .overlay
                .open_fifo_nonblock(&path, access_idx);

            // Determine if this open must block waiting for a peer:
            // - O_RDWR (access_idx == 2) never blocks.
            // - O_NONBLOCK never blocks (O_RDONLY succeeds, O_WRONLY without reader -> ENXIO).
            // - O_RDONLY (access_idx == 0) blocks if no writer is currently present.
            // - O_WRONLY (access_idx == 1) blocks if host open failed (no reader on host).
            if !is_nonblock && access_idx == 0 {
                // Blocking reader: host nonblocking open succeeded (host_fd_opt is Some),
                // but Linux requires waiting until at least one writer is present.
                let Some(host_fd) = host_fd_opt else {
                    return Ok(DispatchOutcome::errno(linux_errno::ENXIO));
                };
                if !crate::dispatch::fifo_beacon::is_writer_present(id) {
                    // Register the opened host read fd as a parked reader:
                    // 1. Keeps the host read fd open across the park so macOS counts it
                    //    and any concurrent O_WRONLY open succeeds on host.
                    // 2. Asserts readers_present in fifo_beacon so writers wake.
                    crate::dispatch::net::set_host_nonblocking(host_fd);
                    let writers_present_read_fd =
                        crate::dispatch::fifo_beacon::writers_present_read_fd(id)
                            .ok_or(linux_errno::EIO)?;
                    let token =
                        crate::dispatch::fifo_beacon::ParkedOpenerToken::new_reader(host_fd, id);
                    if let Some(res) = sink.task_reservation().and_then(Option::take) {
                        let blocking_open =
                            crate::dispatch::retained_open::BlockingOpen::new_fifo_reader(
                                res,
                                id,
                                path.clone(),
                                flags,
                                access_idx,
                                token,
                                writers_present_read_fd,
                            );
                        return Ok(DispatchOutcome::BlockingOpen(blocking_open));
                    }
                }
            } else if !is_nonblock && access_idx == 1 && host_fd_opt.is_none() {
                // Blocking writer without reader on host: park until a reader arrives.
                let (readers_present_read_fd, token) =
                    crate::dispatch::fifo_beacon::ParkedOpenerToken::new_writer(id)
                        .ok_or(linux_errno::EIO)?;
                if let Some(res) = sink.task_reservation().and_then(Option::take) {
                    let blocking_open =
                        crate::dispatch::retained_open::BlockingOpen::new_fifo_writer(
                            res,
                            id,
                            path.clone(),
                            flags,
                            access_idx,
                            token,
                            readers_present_read_fd,
                        );
                    return Ok(DispatchOutcome::BlockingOpen(blocking_open));
                }
            }

            match host_fd_opt {
                Some(host_fd) => {
                    // Track this FIFO end for kernel-backed writer-close EOF
                    // readiness (macOS won't report it — see dispatch::fifo_beacon)
                    // and peer presence.
                    crate::dispatch::fifo_beacon::register_open(host_fd, access_idx);
                    crate::dispatch::net::set_host_nonblocking(host_fd);
                    let description = OpenDescription::HostPipe {
                        // A named FIFO's two ends are opened separately but share
                        // ONE on-disk inode, so the host inode is a join key both
                        // ends agree on (the FASYNC arm/trigger across ends works
                        // for FIFOs as it does for anonymous pipes).
                        pipe_id: host_inode_pipe_id(host_fd),
                        host_fd: HostFdRef::new(host_fd),
                        is_read_end: access != LINUX_O_WRONLY,
                        base: OpenDescriptionBase::new(flags & !LINUX_O_CLOEXEC)
                            .with_fs_identity(carrick_vfs::FsIdentity::Overlay),
                        pty: None,
                        bidirectional: access == LINUX_O_RDWR,
                        write_kind: HostWriteKind::PipeLike,
                        stdio_stream: None,
                    };
                    let status = flags & !LINUX_O_CLOEXEC;
                    let open_file = crate::dispatch::fd_table::OpenFile::from_open_description_with_status_flags(
                        Arc::new(RwLock::new(description)),
                        status,
                        linux_fd_flags_from_open_flags(flags),
                    );
                    let fd = match self.install_opened(sink, open_file) {
                        Ok(InstalledFd::Host(fd)) => fd,
                        Ok(ring) => return Ok(ring.outcome()),
                        Err(e) => return Ok(DispatchOutcome::errno(e)),
                    };
                    self.record_fd_open_path(fd, path.clone());
                    return Ok(DispatchOutcome::returned_i32(fd));
                }
                // The non-blocking open failed — most commonly O_WRONLY with no
                // reader (ENXIO, the correct O_NONBLOCK errno).
                None => return Ok(DispatchOutcome::errno(linux_errno::ENXIO)),
            }
        }

        // /proc/* and /sys/* synthetic file opens now flow through
        // ProcVfs / SysVfs (mounted in `SyscallDispatcher::new`). Any
        // unknown /proc or /sys path returns ENOSYS from the mount
        // and falls through to the overlay+rootfs lookup below, which
        // handles directory entries like /proc itself.

        // A synthetic `/proc` or `/sys` answer is the caller's task view.
        if crate::vfs::may_be_synthetic_virtual_path(&path)
            && let Some(refused) = sink.refuse_native()
        {
            return Ok(refused);
        }
        if let Some(outcome) = Self::record_unimplemented_virtual_file(reporter, &path) {
            return Ok(outcome);
        }
        // O_TRUNC truncates the host inode itself: an in-zone copy leaves the
        // zone first, or its older size and pages would be written back over
        // the truncation.
        if want_trunc {
            crate::el1_delegation::recall_path(self.fs, &path);
        }
        // Layered overlay+rootfs lookup with full openat semantics
        // (O_CREAT/O_EXCL/O_TRUNC, write-promotion of rootfs-only
        // files) lives in RootFsVfs::open_for_dispatch.
        let dispatch_result = self.fs.rootfs_vfs.open_for_dispatch(
            &path,
            want_create,
            want_excl,
            want_trunc,
            writable_request,
        );
        // USDT probe: every guest path-level open, with the resolved
        // path string and resulting size/errno. Lets dtrace operators
        // see exactly what bytes each forked carrick process is
        // serving for paths like /etc/hosts during the apt-resolver
        // run.
        match &dispatch_result {
            Ok(carrick_vfs::vfs::rootfs::OpenDispatchResult::File { contents, .. }) => {
                crate::probes::path_open(&path, contents.len() as u64, 0);
            }
            Ok(carrick_vfs::vfs::rootfs::OpenDispatchResult::RootFsBackedFile {
                metadata, ..
            }) => {
                crate::probes::path_open(&path, metadata.size as u64, 0);
            }
            Ok(carrick_vfs::vfs::rootfs::OpenDispatchResult::HostFile { metadata, .. }) => {
                crate::probes::path_open(&path, metadata.size as u64, 0);
            }
            Ok(carrick_vfs::vfs::rootfs::OpenDispatchResult::Directory { .. }) => {
                crate::probes::path_open(&path, 0, 0);
            }
            Ok(carrick_vfs::vfs::rootfs::OpenDispatchResult::NotFoundCreate) => {
                crate::probes::path_open(&path, 0, 0);
            }
            Err(errno) => {
                crate::probes::path_open(&path, 0, errno.get());
            }
        }
        // O_DIRECTORY: opening anything that isn't a directory fails ENOTDIR
        // (LTP open08). Close a host fd the dispatch already opened so it
        // doesn't leak.
        if open_flags.contains(LinuxOpenFlags::DIRECTORY) {
            match &dispatch_result {
                Ok(carrick_vfs::vfs::rootfs::OpenDispatchResult::HostFile { host_fd, .. }) => {
                    unsafe {
                        libc::close(*host_fd);
                    }
                    return Ok(DispatchOutcome::errno(LINUX_ENOTDIR));
                }
                Ok(carrick_vfs::vfs::rootfs::OpenDispatchResult::File { .. }) => {
                    return Ok(DispatchOutcome::errno(LINUX_ENOTDIR));
                }
                Ok(carrick_vfs::vfs::rootfs::OpenDispatchResult::RootFsBackedFile { .. }) => {
                    return Ok(DispatchOutcome::errno(LINUX_ENOTDIR));
                }
                _ => {}
            }
        }
        // Remember the guest path so readlink(/proc/self/fd/N) can recover it
        // (host-fd-backed descriptions store no path of their own).
        let record_path = path.clone();
        // Whether this open materialized a new file (O_CREAT on a missing path):
        // the inotify hook below emits IN_CREATE for it vs IN_OPEN for an
        // existing-file open. Captured before the match consumes `dispatch_result`.
        let inotify_created = matches!(
            &dispatch_result,
            Ok(carrick_vfs::vfs::rootfs::OpenDispatchResult::NotFoundCreate)
        );
        let description = match dispatch_result {
            Ok(
                existing @ (carrick_vfs::vfs::rootfs::OpenDispatchResult::File { .. }
                | carrick_vfs::vfs::rootfs::OpenDispatchResult::RootFsBackedFile {
                    ..
                }
                | carrick_vfs::vfs::rootfs::OpenDispatchResult::HostFile { .. }
                | carrick_vfs::vfs::rootfs::OpenDispatchResult::Directory { .. }),
            ) => match self.description_for_existing(
                existing,
                path,
                flags,
                want_trunc,
                writable_request || want_create,
            ) {
                Ok(description) => description,
                Err(errno) => return Ok(DispatchOutcome::errno(errno)),
            },
            Ok(carrick_vfs::vfs::rootfs::OpenDispatchResult::NotFoundCreate) => {
                // O_CREAT path: validate the parent directory exists,
                // create the empty overlay entry, return a writable
                // File description.
                // O_CREAT mode: the requested mode masked by the guest umask,
                // exactly like the kernel (`mode & ~umask`). Only applies to a
                // freshly-created file (this branch only runs when no file
                // existed). Previously hardcoded to 0o644, so creat(f, 0777)
                // always yielded 644 and umask had no effect.
                let creds = self.cred_snapshot();
                let create_mode = (mode as u32 & 0o7777) & !(creds.umask & 0o777);
                let metadata = RootFsMetadata {
                    path: Path::new(&path).to_path_buf(),
                    kind: RootFsEntryKind::File,
                    mode: create_mode,
                    size: 0,
                };
                // Disk-backed overlay (--fs host): create + open a real
                // host fd so the new file is fork-shareable. Falls back
                // to the in-memory File for MemoryBackend.
                // A new file is owned by the creating process's effective
                // uid/gid (Linux semantics). carrick stamps it so a guest that
                // setuid()'d to e.g. "nobody" before creating sees the right
                // owner. Root (0,0) is the default, so only stamp non-root.
                let create_uid = creds.fsuid;
                let mut create_gid = creds.fsgid;
                // ONE layered lookup of the parent answers both questions:
                // it must be a directory (ENOENT otherwise), and a SETGID
                // directory hands the new file ITS group, not the creator's
                // fsgid (creat08/open10/mknod05). The file's own setgid bit
                // is carried by `mode`; here we only fix the owning group.
                if let Some(parent) = Path::new(&path).parent() {
                    let parent_str = display_rootfs_path(parent);
                    let parent_md = match self.layered_metadata(&parent_str) {
                        Ok(md) if md.kind == RootFsEntryKind::Directory => md,
                        _ => return Ok(DispatchOutcome::errno(LINUX_ENOENT)),
                    };
                    if parent_md.mode & 0o2000 != 0
                        && let Some((_, pgid)) = self.fs.rootfs_vfs.overlay.get_owner(&parent_str)
                    {
                        create_gid = pgid;
                    }
                }
                let stamp_owner = !create_uid.is_root() || !create_gid.is_root();
                // A host refusal (`ENFILE`: the host would not give carrick
                // the descriptor the guest is entitled to) is the guest's
                // errno — never lowered to the in-memory create below, whose
                // own failure is the backend's `EINVAL`.
                let created = match self
                    .fs
                    .rootfs_vfs
                    .create_raw_fd(&path, create_mode, want_trunc)
                {
                    carrick_vfs::fs_backend::HostFdOpen::Served(created) => Some(created),
                    carrick_vfs::fs_backend::HostFdOpen::Refused(refused) => {
                        return Ok(DispatchOutcome::errno(refused));
                    }
                    carrick_vfs::fs_backend::HostFdOpen::Unavailable => None,
                };
                if let Some(created) = created {
                    let host_fd = created.fd;
                    // One identity for the new descriptor, read by the VFS
                    // from the descriptor itself inside the create
                    // transaction; every consumer below reuses it.
                    let (host_fd_ref, inode) = HostFdRef::adopt_with_known_identity(
                        host_fd,
                        carrick_guest_mem::PrivateFileSource::Mutable,
                        created.inode,
                    );
                    if let Some(inode) = inode {
                        self.fs.reset_host_sparse_extents_for_inode(inode, 0);
                        self.fs.rootfs_vfs.invalidate_host_inode(inode);
                    }
                    debug_assert!(crate::dispatch::net::host_fd_is_nonblocking(host_fd));
                    // A backend that created with the host umask (or could not
                    // represent the mode natively) still needs the guest mode
                    // forced onto the new file.
                    if !created.mode_applied {
                        let _ = self.fs.rootfs_vfs.set_mode(&path, create_mode);
                    }
                    if stamp_owner {
                        let _ =
                            self.fs
                                .rootfs_vfs
                                .set_owner(&path, Some(create_uid), Some(create_gid));
                    }
                    let mut base = OpenDescriptionBase::new(flags & !LINUX_O_CLOEXEC);
                    if let Some(inode) = inode {
                        base = base.with_inode(inode);
                    }
                    OpenDescription::HostFile {
                        host_fd: host_fd_ref,
                        metadata,
                        base,
                        // A newly-created file's GUEST writability is its
                        // access mode, NOT the O_CREAT flag: O_RDONLY|O_CREAT
                        // creates the file but a later write/ftruncate on the
                        // fd is EINVAL (ftruncate03 read_fd). The host fd is
                        // still opened RW above so creation/overlay works.
                        writable: writable_request,
                    }
                } else {
                    match self.fs.rootfs_vfs.create_file(&path) {
                        Ok(()) => {}
                        Err(carrick_vfs::fs_backend::BackendError::Host(refused)) => {
                            return Ok(DispatchOutcome::errno(refused));
                        }
                        Err(_) => return Ok(DispatchOutcome::errno(LINUX_EINVAL)),
                    }
                    let _ = self.fs.rootfs_vfs.set_mode(&path, create_mode);
                    if stamp_owner {
                        let _ =
                            self.fs
                                .rootfs_vfs
                                .set_owner(&path, Some(create_uid), Some(create_gid));
                    }
                    let inode = carrick_vfs::InodeIdentity::new(
                        0,
                        super::inode_for_path(std::path::Path::new(&path)),
                    );
                    OpenDescription::File {
                        path,
                        metadata,
                        contents: FileContents::dense(Vec::new()),
                        offset: 0,
                        base: OpenDescriptionBase::new(flags & !LINUX_O_CLOEXEC).with_inode(inode),
                        // Guest writability follows the access mode, not
                        // O_CREAT (O_RDONLY|O_CREAT → read-only fd).
                        writable: writable_request,
                    }
                }
            }
            Err(errno) => return Ok(DispatchOutcome::errno(errno)),
        };

        let needs_recorded_path = !matches!(
            &description,
            OpenDescription::File { .. } | OpenDescription::Directory { .. }
        );
        let opened_is_dir = matches!(&description, OpenDescription::Directory { .. });
        let status = flags & !LINUX_O_CLOEXEC;
        let open_file =
            crate::dispatch::fd_table::OpenFile::from_open_description_with_status_flags(
                Arc::new(RwLock::new(description)),
                status,
                linux_fd_flags_from_open_flags(flags),
            );
        if inotify_created {
            open_file.description.common().set_created(true);
        }
        // A native descriptor has no host slot to record a path against,
        // and raises no watcher events (see its admission above).
        let fd = match self.install_opened(sink, open_file) {
            Ok(InstalledFd::Host(fd)) => fd,
            Ok(ring) => return Ok(ring.outcome()),
            Err(e) => return Ok(DispatchOutcome::errno(e)),
        };
        // Always record the path for the inotify AND fanotify read/write/close
        // hooks, even for in-memory File/Directory descriptions (they otherwise
        // skip recording); the recorded entry is dropped when the fd closes.
        // This is the only path by which a later read(2)/write(2)/close(2)
        // recovers the watched guest path.
        //
        // The fanotify half is load-bearing for a DIRECTORY: under `--fs host`
        // a regular file gets a `HostFile` description (which records anyway)
        // but a directory gets `Directory`, which does not. Omitting fanotify
        // here silently dropped `FAN_CLOSE_NOWRITE` for `close(2)` on a marked
        // directory — fanotify02's eighth and final event — while every event
        // on a file still worked, which is exactly the kind of gap that reads
        // as "delivery works" until one case disagrees.
        if needs_recorded_path
            || !self.fs.inotify_registry.is_empty()
            || !self.fs.fanotify_registry.is_empty()
        {
            self.record_fd_open_path(fd, record_path.clone());
        }
        let Some(context) = sink.context() else {
            return Ok(DispatchOutcome::returned_i32(fd));
        };
        // inotify: O_CREAT that created the file is IN_CREATE on the parent dir;
        // any other successful open is IN_OPEN on the object itself (and, for a
        // directory open, IN_OPEN|IN_ISDIR). The registry fast-exits when nothing
        // is watched, so this is ~free in the common case.
        if !self.fs.inotify_registry.is_empty() && !crate::fanotify::internal_open_in_progress() {
            if inotify_created {
                self.inotify_child(&record_path, carrick_abi::LINUX_IN_CREATE, opened_is_dir);
            }
            // Any successful open is IN_OPEN, delivered BOTH to a watch on the
            // object itself (self) AND to a watch on its parent directory (child,
            // name = basename) — the kernel reports a child's open to the dir
            // watch with the child's name (inotify02 watches the dir and asserts
            // IN_OPEN with name=test_file1). A create also "opens" the new file.
            // Parent (child) event precedes the self event, matching Linux
            // fsnotify ordering (inotify10).
            self.inotify_child(&record_path, carrick_abi::LINUX_IN_OPEN, opened_is_dir);
            self.inotify_self(&record_path, carrick_abi::LINUX_IN_OPEN);
        }
        // fanotify FAN_OPEN. One event per open regardless of how many marks
        // match; `opened_is_dir` is passed through because it is already known
        // here and gates FAN_ONDIR.
        self.fanotify_notify_kind(
            context,
            &record_path,
            carrick_abi::LinuxFanotifyEvents::OPEN,
            opened_is_dir,
        );
        if inotify_created {
            self.dnotify_child(context, &record_path, LinuxDnotifyMask::CREATE);
        }
        Ok(DispatchOutcome::returned_i32(fd))
    }

    // === Trusted-dirfd fast lane (`--fs host`) ===
    //
    // A directory opened through the host backend's contained fast path
    // carries a TRUSTED host dirfd (see [`TrustedHostDir`]): its real host
    // path byte-equals sandbox_root + guest path, so a SINGLE-component child
    // name resolved against it with `O_NOFOLLOW` cannot escape (no "..", no
    // symlink following) — structural containment, NO per-op `F_GETPATH`.
    // That serves the fs-walk hot loop (openat / newfstatat / faccessat on
    // getdents output, and getdents itself) at host-syscall parity instead of
    // paying the per-op dispatch resolution stack (anchor re-verify,
    // validate_parents_fast, canonicalize probe, layered stat). Trust only
    // ever flows from the contained fast path; the VFS synthetic mounts and
    // the memory backend keep today's paths.

    /// The single path component `path` names, when the trusted-dirfd lane
    /// may serve it: non-empty, no '/', not "."/"..", within NAME_MAX, and
    /// ASCII — a non-ASCII leaf could be a Unicode alias of a
    /// differently-normalized on-disk name, which only the slow path's
    /// byte-exact readdir guard can reject.
    pub(super) fn trusted_lane_component(path: &str) -> Option<&str> {
        if path.is_empty()
            || path.len() > 255
            || !path.is_ascii()
            || path == "."
            || path == ".."
            || path.contains('/')
        {
            return None;
        }
        Some(path)
    }

    /// The guest directory path + trusted host dirfd behind guest fd `dirfd`,
    /// when its open description is a trusted Directory. `None` for AT_FDCWD,
    /// negative fds, and every untrusted description.
    pub(super) fn trusted_dir_of(&self, dirfd: u64) -> Option<(String, TrustedHostDir)> {
        let fd = dirfd as i32;
        if fd < 0 {
            return None; // AT_FDCWD and friends
        }
        let description = self.path_base_description(carrick_fd_core::Fd(fd))?;
        let open = crate::kernel::FileDescription::inspect(&description)?;
        match &*open {
            OpenDescription::Directory {
                path,
                trusted_host_dir: Some(trusted),
                ..
            } => Some((path.clone(), trusted.clone())),
            _ => None,
        }
    }

    /// Compose `dir/name` and gate it for the trusted lane: the child must be
    /// outside every synthetic tree and VFS mount (a bind mount or /proc /sys
    /// /dev target under the trusted dir is claimed by its mount, never by
    /// the scratch). `None` ⇒ the caller takes the full path.
    pub(super) fn trusted_child_path(&self, dir: &str, name: &str) -> Option<String> {
        let full = if dir == "/" {
            format!("/{name}")
        } else {
            format!("{dir}/{name}")
        };
        if full.starts_with("/proc") || full.starts_with("/sys") || full.starts_with("/dev") {
            return None;
        }
        if self.fs.vfs_mounts.resolve(&full).is_some() {
            return None;
        }
        Some(full)
    }

    /// Direct absolute read from an upper-absent immutable cached lower.
    /// Every shape whose Linux semantics need the full resolver (relative
    /// dirfds, final-component nofollow, creates/writes, directories, mounts,
    /// chroot, DAC/inotify) fails closed to the historical path.
    pub(super) fn try_immutable_lower_absolute_open(
        &self,
        dirfd: u64,
        path: &str,
        flags: u64,
        reservation: &mut Option<crate::kernel::objects::FileSlotReservation>,
    ) -> Option<DispatchOutcome> {
        use std::os::fd::IntoRawFd as _;

        if !trusted_fs_lane_enabled()
            || dirfd != LINUX_AT_FDCWD
            || !path.starts_with('/')
            || !self.cred_snapshot().euid.is_root()
            || !self.fs.inotify_registry.is_empty()
            || !self.fs.fanotify_registry.is_empty()
        {
            return None;
        }
        let open_flags = LinuxOpenFlags::from_bits_retain(flags);
        if flags & LINUX_O_ACCMODE != LINUX_O_RDONLY
            || open_flags.intersects(
                LinuxOpenFlags::CREAT
                    | LinuxOpenFlags::TRUNC
                    | LinuxOpenFlags::EXCL
                    | LinuxOpenFlags::TMPFILE
                    | LinuxOpenFlags::PATH
                    | LinuxOpenFlags::DIRECTORY
                    | LinuxOpenFlags::NOFOLLOW,
            )
        {
            return None;
        }
        if self
            .captured_fs_context()
            .chroot_root()
            .as_deref()
            .is_some_and(|root| root != "/")
            || path.starts_with("/proc")
            || path.starts_with("/sys")
            || path.starts_with("/dev")
            || self.fs.vfs_mounts.resolve(path).is_some()
        {
            return None;
        }
        let (file, metadata) = match self.fs.rootfs_vfs.open_immutable_lower_readonly(path) {
            carrick_vfs::fs_backend::ImmutableHostFileOpen::Served { file, metadata } => {
                (file, metadata)
            }
            carrick_vfs::fs_backend::ImmutableHostFileOpen::Missing => {
                return Some(DispatchOutcome::errno(LINUX_ENOENT));
            }
            carrick_vfs::fs_backend::ImmutableHostFileOpen::Fallback => return None,
        };
        let raw = file.into_raw_fd();
        debug_assert!(crate::dispatch::net::host_fd_is_nonblocking(raw));
        crate::probes::path_open(path, metadata.size as u64, 0);
        let mut st: libc::stat = unsafe { core::mem::zeroed() };
        let inode = if unsafe { libc::fstat(raw, &mut st) } == 0 {
            Some(carrick_vfs::InodeIdentity::new(
                st.st_dev as u64,
                st.st_ino as u64,
            ))
        } else {
            None
        };
        let mut base = OpenDescriptionBase::new(flags & !LINUX_O_CLOEXEC);
        if let Some(inode) = inode {
            base = base.with_inode(inode);
        }
        let description = OpenDescription::HostFile {
            host_fd: HostFdRef::with_private_file_source(
                raw,
                carrick_guest_mem::PrivateFileSource::ImmutableLower,
            ),
            metadata,
            base,
            writable: false,
        };
        let status = flags & !LINUX_O_CLOEXEC;
        let open_file =
            crate::dispatch::fd_table::OpenFile::from_open_description_with_status_flags(
                Arc::new(RwLock::new(description)),
                status,
                linux_fd_flags_from_open_flags(flags),
            );
        let fd = match self.install_admitted_open_file(reservation, open_file) {
            Ok(fd) => fd,
            Err(e) => return Some(DispatchOutcome::errno(e)),
        };
        self.record_fd_open_path(fd, path.to_owned());
        Some(DispatchOutcome::returned_i32(fd))
    }

    /// `--fs host` trusted directory open — the lane SEED. A plain read-only
    /// directory open outside every mount is served by ONE contained
    /// `openat(O_DIRECTORY)` with a byte-exact containment proof
    /// ([`FsBackend::open_trusted_dir_fd`]), skipping `open_for_dispatch`'s
    /// eager per-child directory materialization entirely (entries stream on
    /// the first getdents64). `find`-style walks open the walk root once by
    /// absolute path, then recurse `openat(dirfd, name)` through
    /// [`Self::try_trusted_dirfd_openat`], which keeps every served child
    /// directory on the lane. Every dispatch-level gate (DAC, O_NOATIME, the
    /// FIFO interception) has already run when this is consulted.
    fn try_open_trusted_dir(
        &self,
        path: &str,
        flags: u64,
        reservation: &mut Option<crate::kernel::objects::FileSlotReservation>,
    ) -> Option<DispatchOutcome> {
        // Default ON with an exact `=0` escape hatch (AGENTS.md): this is the
        // SEED of the whole trusted-dirfd lane — with no directory ever
        // trusted, every dependent fast path (`try_trusted_dirfd_openat`,
        // `try_trusted_dirfd_stat`, the F_OK lane, streamed getdents) falls
        // back to the resolving path on its own, so one switch bisects the
        // entire lane against the historical behaviour.
        if !trusted_fs_lane_enabled() {
            return None;
        }
        // Notification hooks must keep today's path: the fast lane installs
        // the directory description without reaching the FAN_OPEN / IN_OPEN
        // emission at the end of the resolving open, so a fanotify mark on a
        // directory with FAN_ONDIR (LTP fanotify04, probe `fanotifyondir`)
        // saw no event while any inotify watch already steered around the
        // lane. chroot rebases absolute resolution, so keep the lane out of
        // it too.
        if !self.fs.inotify_registry.is_empty() || !self.fs.fanotify_registry.is_empty() {
            return None;
        }
        if self
            .captured_fs_context()
            .chroot_root()
            .as_deref()
            .is_some_and(|root| root != "/")
        {
            return None;
        }
        if path.starts_with("/proc") || path.starts_with("/sys") || path.starts_with("/dev") {
            return None;
        }
        if self.fs.vfs_mounts.resolve(path).is_some() {
            return None;
        }
        let trusted = if let Some(rootfs) = self.fs.rootfs_vfs.rootfs.as_ref() {
            // A lower anchor is exact only while the sparse upper contributes
            // nothing at this directory. Sample the fork-shared structural
            // generation around both proofs so a concurrent mutation makes
            // the anchor stale before it can serve a child.
            let generation = self.fs.rootfs_vfs.overlay.structural_generation();
            if self.fs.rootfs_vfs.overlay.fast_nofollow_absent(path) {
                let host_fd = rootfs.open_trusted_dir_fd(path)?;
                if self.fs.rootfs_vfs.overlay.structural_generation() != generation {
                    return None;
                }
                TrustedHostDir::immutable_lower(host_fd, generation)
            } else {
                // The upper holds something here. If the IMMUTABLE lower has
                // no entry at this path — `NotFound` is the only authoritative
                // answer; an I/O or shape error keeps the exact path — its
                // absence is permanent for every descendant, so the upper
                // directory is the whole merged namespace of that subtree
                // (LTP `creat05`'s guest-made scratch dir). A whiteouted or
                // merged directory still takes the layered path.
                if !matches!(
                    rootfs.symlink_metadata(path),
                    Err(carrick_vfs::rootfs::RootFsError::NotFound(_))
                ) {
                    return None;
                }
                let host_fd = self.fs.rootfs_vfs.overlay.open_trusted_dir_fd(path)?;
                TrustedHostDir::merged_upper(host_fd)
            }
        } else {
            let host_fd = self.fs.rootfs_vfs.overlay.open_trusted_dir_fd(path)?;
            TrustedHostDir::merged_upper(host_fd)
        };
        crate::probes::path_open(path, 0, 0);
        let metadata = RootFsMetadata {
            path: Path::new(path).to_path_buf(),
            kind: RootFsEntryKind::Directory,
            // Parity with open_for_dispatch's Directory arm, which reports a
            // fixed 0o755 on directory open descriptions.
            mode: 0o755,
            size: 0,
        };
        let description = OpenDescription::Directory {
            path: path.to_owned(),
            metadata,
            listing: DirListing::Pending,
            offset: 0,
            base: OpenDescriptionBase::new(flags & !LINUX_O_CLOEXEC),
            trusted_host_dir: Some(trusted),
        };
        let status = flags & !LINUX_O_CLOEXEC;
        let open_file =
            crate::dispatch::fd_table::OpenFile::from_open_description_with_status_flags(
                Arc::new(RwLock::new(description)),
                status,
                linux_fd_flags_from_open_flags(flags),
            );
        let fd = match self.install_admitted_open_file(reservation, open_file) {
            Ok(fd) => fd,
            Err(e) => return Some(DispatchOutcome::errno(e)),
        };
        Some(DispatchOutcome::returned_i32(fd))
    }

    pub(super) fn try_dentry_fast_open(
        &self,
        path: &str,
        flags: u64,
        access: u64,
        writable_request: bool,
        reservation: &mut Option<crate::kernel::objects::FileSlotReservation>,
    ) -> Option<DispatchOutcome> {
        let open_flags = LinuxOpenFlags::from_bits_retain(flags);
        if open_flags.intersects(
            LinuxOpenFlags::NOFOLLOW
                | LinuxOpenFlags::DIRECTORY
                | LinuxOpenFlags::TMPFILE
                | LinuxOpenFlags::PATH,
        ) || (access != LINUX_O_RDONLY && access != LINUX_O_RDWR && access != LINUX_O_WRONLY)
            || !path.starts_with('/')
            || path.ends_with('/')
            || path.ends_with("/.")
            || path.split('/').any(|c| c == "..")
            || path.starts_with("/proc")
            || path.starts_with("/sys")
            || path.starts_with("/dev")
            || !self.dac_overrides_permissions()
            || !self.fs.inotify_registry.is_empty()
            || !self.fs.fanotify_registry.is_empty()
            || self.fs.vfs_mounts.has_mount(path)
        {
            return None;
        }

        match self.fs.rootfs_vfs.dentry_fast_open(path, writable_request) {
            Ok((host_fd, real, canonical_path, source)) => {
                use std::os::fd::IntoRawFd;
                let raw = host_fd.into_raw_fd();
                debug_assert!(crate::dispatch::net::host_fd_is_nonblocking(raw));
                crate::probes::path_open(path, real.size, 0);
                let metadata = RootFsMetadata {
                    path: std::path::Path::new(path).to_path_buf(),
                    kind: RootFsEntryKind::File,
                    mode: real.mode,
                    size: usize::try_from(real.size).unwrap_or(usize::MAX),
                };
                let (host_fd_ref, inode) = HostFdRef::adopt_with_identity(raw, source);
                let known_guest_ino = (source == carrick_guest_mem::PrivateFileSource::Mutable
                    && inode.is_some_and(|id| real.ino != id.ino))
                .then_some(real.ino);
                let base = self.attach_host_file_identity(
                    OpenDescriptionBase::new(flags & !LINUX_O_CLOEXEC),
                    inode,
                    known_guest_ino,
                );
                let description = OpenDescription::HostFile {
                    host_fd: host_fd_ref,
                    metadata,
                    base,
                    writable: writable_request,
                };
                let status = flags & !LINUX_O_CLOEXEC;
                let open_file =
                    crate::dispatch::fd_table::OpenFile::from_open_description_with_status_flags(
                        Arc::new(RwLock::new(description)),
                        status,
                        linux_fd_flags_from_open_flags(flags),
                    );
                let fd = match self.install_admitted_open_file(reservation, open_file) {
                    Ok(fd) => fd,
                    Err(e) => return Some(DispatchOutcome::errno(e)),
                };
                self.record_fd_open_path(fd, canonical_path);
                Some(DispatchOutcome::returned_i32(fd))
            }
            Err(LINUX_ENOENT) => Some(DispatchOutcome::errno(LINUX_ENOENT)),
            Err(LINUX_EISDIR) if writable_request => Some(DispatchOutcome::errno(LINUX_EISDIR)),
            Err(_) => None,
        }
    }

    /// Single-component `openat` through a TRUSTED host dirfd: service the
    /// open DIRECTLY against the host dirfd (one openat + fstat + one
    /// flistxattr-gated xattr peek), skipping `resolve_at_path` and the
    /// layered open stack. `None` ⇒ take the full path. A served directory is
    /// itself trusted (the walk's recursion stays on the lane); symlink
    /// children (`ELOOP`), FIFOs, marker nodes, and every surprise fall back
    /// to the exact slow path.
    pub(super) fn try_trusted_dirfd_openat(
        &self,
        dirfd: u64,
        path: &str,
        flags: u64,
        reservation: &mut Option<crate::kernel::objects::FileSlotReservation>,
    ) -> Option<DispatchOutcome> {
        use std::os::fd::{FromRawFd, OwnedFd};
        let open_flags = LinuxOpenFlags::from_bits_retain(flags);
        // Creating/truncating opens and the special modes keep the full path
        // (sandboxed parent creation, exact O_TRUNC, O_TMPFILE/O_PATH
        // modeling).
        if open_flags.intersects(
            LinuxOpenFlags::CREAT
                | LinuxOpenFlags::TRUNC
                | LinuxOpenFlags::EXCL
                | LinuxOpenFlags::TMPFILE
                | LinuxOpenFlags::PATH,
        ) {
            return None;
        }
        let name = Self::trusted_lane_component(path)?;
        let (dir_path, trusted_dir) = self.trusted_dir_of(dirfd)?;
        if !trusted_dir
            .namespace_is_current_against(self.fs.rootfs_vfs.overlay.structural_generation())
        {
            return None;
        }
        let host_dir = &trusted_dir.fd;
        let full = self.trusted_child_path(&dir_path, name)?;
        // inotify watches and fanotify marks need the slow path's IN_OPEN /
        // FAN_OPEN bookkeeping; a non-root euid needs its DAC checks (root —
        // the overwhelming default — bypasses both DAC and search permission).
        if !self.fs.inotify_registry.is_empty()
            || !self.fs.fanotify_registry.is_empty()
            || !self.cred_snapshot().euid.is_root()
        {
            return None;
        }
        let access = flags & LINUX_O_ACCMODE;
        let write = access == LINUX_O_WRONLY || access == LINUX_O_RDWR;
        // A write-intent open of a lower child must take the layered copy-up
        // path, never hand out a writable descriptor of the shared cache.
        if write && matches!(trusted_dir.anchor, TrustedAnchor::ImmutableLower { .. }) {
            return None;
        }
        let name_c = std::ffi::CString::new(name).ok()?;
        // Mirrors `fast_open_for_guest`: O_NONBLOCK so a racing FIFO can
        // never block the dispatcher; O_NOFOLLOW so a symlink child is ELOOP
        // (the slow path re-roots its target under the GUEST root); O_NOCTTY
        // defensively; and the guest's OWN access mode (a live MAP_SHARED
        // alias of a read-only description upgrades the host fd in place at
        // map time — `FsBackend::upgrade_host_fd_for_shared_map`).
        let base = libc::O_NONBLOCK | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NOCTTY;
        let last_errno = || std::io::Error::last_os_error().raw_os_error();
        // A read-only O_DIRECTORY request (every walker's dir open) opens the
        // directory directly; the kernel's O_DIRECTORY gives authoritative
        // ENOTDIR.
        let raw = if open_flags.contains(LinuxOpenFlags::DIRECTORY) && !write {
            let raw = unsafe {
                libc::openat(
                    host_dir.raw(),
                    name_c.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | base,
                )
            };
            if raw < 0 {
                // A missing name is authoritative. ENOTDIR is authoritative
                // ONLY when the guest itself asked O_NOFOLLOW: this probe
                // carries O_NOFOLLOW, and macOS reports ENOTDIR (not ELOOP)
                // for a SYMLINK-to-directory child under
                // O_DIRECTORY|O_NOFOLLOW — which a guest that asked for
                // neither O_NOFOLLOW nor a refusal must see FOLLOWED to the
                // target directory (serving ENOTDIR there broke test_glob's
                // symlink cases). A guest that DID ask O_NOFOLLOW gets
                // ENOTDIR from Linux for every non-directory leaf — regular,
                // FIFO, and symlink whether to a file or a directory (Docker
                // oracle, 2026-09-02) — so the host answer is exact and the
                // ~10-host-call resolving fallback LTP creat05 paid per
                // cleanup probe is unnecessary. Everything else falls back.
                return match last_errno() {
                    Some(libc::ENOENT) => Some(DispatchOutcome::errno(LINUX_ENOENT)),
                    Some(libc::ENOTDIR) if open_flags.contains(LinuxOpenFlags::NOFOLLOW) => {
                        Some(DispatchOutcome::errno(LINUX_ENOTDIR))
                    }
                    _ => None,
                };
            }
            raw
        } else {
            let accmode = if write { libc::O_RDWR } else { libc::O_RDONLY };
            let raw = unsafe { libc::openat(host_dir.raw(), name_c.as_ptr(), accmode | base, 0) };
            if raw < 0 {
                // A missing name is AUTHORITATIVE under a trusted dir: the
                // scratch is the merged truth, no mount claims the path, and
                // O_CREAT was excluded above. A symlink child goes to the full
                // path (guest O_NOFOLLOW → ELOOP there), as does every other
                // error (a write-intent open of a directory lands on the slow
                // path's exact EISDIR).
                return if last_errno() == Some(libc::ENOENT) {
                    Some(DispatchOutcome::errno(LINUX_ENOENT))
                } else {
                    None
                };
            }
            raw
        };
        // SAFETY: freshly-opened owned fd; drop closes it on every fallback.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(raw, &mut st) } != 0 {
            return None;
        }
        let typ = st.st_mode as u32 & libc::S_IFMT as u32;
        if typ == libc::S_IFDIR as u32 {
            // Write-intent dir opens never reach here (the O_RDWR attempt
            // fails EISDIR → fallback → the slow path's exact EISDIR).
            crate::probes::path_open(&full, 0, 0);
            let metadata = RootFsMetadata {
                path: Path::new(&full).to_path_buf(),
                kind: RootFsEntryKind::Directory,
                mode: 0o755,
                size: 0,
            };
            let description = OpenDescription::Directory {
                path: full,
                metadata,
                listing: DirListing::Pending,
                offset: 0,
                base: OpenDescriptionBase::new(flags & !LINUX_O_CLOEXEC),
                // Single-component + O_NOFOLLOW under a trusted dir preserves
                // the byte-exact anchor: the served dir is itself trusted on
                // the same layer.
                trusted_host_dir: Some(trusted_dir.child(fd)),
            };
            let status = flags & !LINUX_O_CLOEXEC;
            let open_file =
                crate::dispatch::fd_table::OpenFile::from_open_description_with_status_flags(
                    Arc::new(RwLock::new(description)),
                    status,
                    linux_fd_flags_from_open_flags(flags),
                );
            let new_fd = match self.install_admitted_open_file(reservation, open_file) {
                Ok(fd) => fd,
                Err(e) => return Some(DispatchOutcome::errno(e)),
            };
            return Some(DispatchOutcome::returned_i32(new_fd));
        }
        if typ != libc::S_IFREG as u32 {
            // FIFO (must route through the non-blocking FIFO machinery),
            // real device/socket nodes: exact slow path. The O_NONBLOCK
            // probe fd closes here without ever blocking.
            return None;
        }
        if open_flags.contains(LinuxOpenFlags::DIRECTORY) {
            // O_DIRECTORY of a regular child: authoritative ENOTDIR.
            return Some(DispatchOutcome::errno(LINUX_ENOTDIR));
        }
        // Marker nodes (bound AF_UNIX sockets, mknod devices) carry their
        // guest TYPE in xattrs; the slow path owns their open semantics.
        // With the root markers proving no metadata xattrs or marker nodes
        // exist anywhere, the pass is skipped outright.
        let (override_mode, _uid, _gid, is_socket) =
            if self.fs.rootfs_vfs.overlay.serves_plain_metadata() {
                (None, None, None, false)
            } else {
                carrick_vfs::fs_backend::fd_carrick_meta(raw)
            };
        if is_socket || override_mode.is_some_and(|m| m & LINUX_S_IFMT != 0) {
            return None;
        }
        let on_disk_mode = st.st_mode as u32 & 0o7777;
        let mode = override_mode
            .map(|m| m & 0o7777)
            .unwrap_or(if on_disk_mode == 0 {
                0o644
            } else {
                on_disk_mode
            });
        // Opened O_NONBLOCK above, which is exactly the host-fd invariant
        // every other install site enforces; the guest's OWN flags live in
        // the description, not the host fd.
        debug_assert!(crate::dispatch::net::host_fd_is_nonblocking(raw));
        crate::probes::path_open(&full, st.st_size as u64, 0);
        let metadata = RootFsMetadata {
            path: Path::new(&full).to_path_buf(),
            kind: RootFsEntryKind::File,
            mode,
            size: st.st_size as usize,
        };
        let inode = carrick_vfs::InodeIdentity::new(st.st_dev as u64, st.st_ino as u64);
        let base = self.attach_host_file_identity(
            OpenDescriptionBase::new(flags & !LINUX_O_CLOEXEC),
            Some(inode),
            None,
        );
        let description = OpenDescription::HostFile {
            host_fd: trusted_dir.adopt_child_file(fd),
            metadata,
            base,
            writable: write,
        };
        let status = flags & !LINUX_O_CLOEXEC;
        let open_file =
            crate::dispatch::fd_table::OpenFile::from_open_description_with_status_flags(
                Arc::new(RwLock::new(description)),
                status,
                linux_fd_flags_from_open_flags(flags),
            );
        let new_fd = match self.install_admitted_open_file(reservation, open_file) {
            Ok(fd) => fd,
            Err(e) => return Some(DispatchOutcome::errno(e)),
        };
        // readlink(/proc/self/fd/N) recovers the guest path from
        // fd_open_paths for host-fd-backed descriptions (slow-arm parity).
        self.record_fd_open_path(new_fd, full);
        Some(DispatchOutcome::returned_i32(new_fd))
    }

    fn attach_host_file_identity(
        &self,
        mut base: OpenDescriptionBase,
        inode: Option<carrick_vfs::InodeIdentity>,
        known_guest_ino: Option<u64>,
    ) -> OpenDescriptionBase {
        if let Some(inode) = inode {
            base = base.with_inode(inode);
            if let Some(guest_ino) = known_guest_ino
                .or_else(|| self.fs.rootfs_vfs.guest_ino_for_host(inode.dev, inode.ino))
            {
                base = base.with_guest_ino(guest_ino);
            }
        } else if let Some(guest_ino) = known_guest_ino {
            base = base.with_guest_ino(guest_ino);
        }
        base
    }

    /// Try to satisfy an open via the VFS mount table. Returns
    /// `Installed(fd)` when a mount handled it, `Errno(e)` when a
    /// mount explicitly failed, and `FallThrough` when no mount
    /// claimed the path (or the claiming mount returned ENOSYS). The
    /// caller wraps the legacy lookup chain inside `FallThrough`.
    pub(super) fn try_vfs_open(
        &self,
        sink: &mut OpenSink<'_>,
        path: &str,
        access: u64,
        flags: u64,
        create_mode: u32,
    ) -> VfsOpenAttempt {
        let Some(m) = self.fs.vfs_mounts.resolve(path) else {
            return VfsOpenAttempt::FallThrough;
        };
        // A native caller has no task view: refuse task-relative trees or
        // terminal attaches before locking process state or letting the mount
        // act.
        if let OpenSink::Native(native) = sink
            && m.vfs.open_needs_caller_task(&m.full_path)
            && !m.vfs.open_with_native_zone(&m.full_path)
        {
            native.refuse();
            return VfsOpenAttempt::Errno(LINUX_ENOSYS);
        }
        // Build the OpenContext only after a mount claims the path. Rootfs and
        // overlay fallthrough opens are the hot path and do not need proc, fd,
        // signal, or memory snapshots for VFS mounts.
        let creds = self.cred_snapshot();
        let is_native = matches!(sink, OpenSink::Native(_));
        let native_proc_thread = is_native && m.vfs.open_with_native_zone(&m.full_path);
        let (timerslack_ns, guest_arch, exec_path, argv, task_comm, env) = {
            let proc = self.proc.lock();
            if is_native {
                (
                    0,
                    proc.reported_arch(),
                    if native_proc_thread {
                        proc.executable_path.clone()
                    } else {
                        String::new()
                    },
                    Vec::new(),
                    if native_proc_thread {
                        linux_task_name_to_string(&proc.task_name)
                    } else {
                        String::new()
                    },
                    Vec::new(),
                )
            } else {
                (
                    proc.timerslack,
                    proc.reported_arch(),
                    proc.executable_path.clone(),
                    proc.argv.clone(),
                    linux_task_name_to_string(&proc.task_name),
                    proc.env.clone(),
                )
            }
        };
        let (context, registry) = match sink {
            OpenSink::Task {
                context, registry, ..
            } => (*context, *registry),
            // A non-task mount sees only the caller's credentials, the run's
            // reported guest ISA, and the serving carrier's CPU topology.
            OpenSink::Native(native) => {
                let kernel = Arc::clone(self.kernel_binding.read().kernel());
                let guest_cpus = Some(kernel.guest_cpus());
                if let Some(request) =
                    crate::vfs::proc::parse_native_proc_thread_request(&m.full_path)
                {
                    let resolved = resolve_native_proc_thread_request(
                        &kernel,
                        Some(&native.owner),
                        native.waiter,
                        None,
                        request,
                    );
                    if matches!(
                        request,
                        crate::vfs::proc::NativeProcThreadRequest::Syscall(_)
                    ) && resolved.target_syscall.is_some()
                        && resolved.caller_creds.is_none()
                    {
                        return VfsOpenAttempt::Errno(carrick_abi::LINUX_EACCES);
                    }
                    let (
                        ruid,
                        euid,
                        suid,
                        fsuid,
                        rgid,
                        egid,
                        sgid,
                        fsgid,
                        caller_cap_sys_ptrace,
                        caller_cap_dac_override,
                        caller_cap_dac_read_search,
                    ) = resolved.caller_creds.map_or(
                        (
                            creds.ruid,
                            creds.euid,
                            creds.suid,
                            creds.fsuid,
                            creds.rgid,
                            creds.egid,
                            creds.sgid,
                            creds.fsgid,
                            false,
                            false,
                            false,
                        ),
                        |cc| {
                            (
                                cc.ptrace.ruid,
                                cc.euid,
                                cc.suid,
                                cc.ptrace.fsuid,
                                cc.ptrace.rgid,
                                cc.egid,
                                cc.sgid,
                                cc.ptrace.fsgid,
                                cc.ptrace.has_cap_sys_ptrace,
                                cc.has_cap_dac_override,
                                cc.has_cap_dac_read_search,
                            )
                        },
                    );
                    let exec_path_provider =
                        || Some(std::borrow::Cow::Borrowed(exec_path.as_str()));
                    let task_comm_provider =
                        || Some(std::borrow::Cow::Borrowed(task_comm.as_str()));
                    let ctx = carrick_vfs::OpenContext {
                        guest_cpus,
                        guest_arch,
                        ruid,
                        euid,
                        suid,
                        fsuid,
                        rgid,
                        egid,
                        sgid,
                        fsgid,
                        caller_cap_sys_ptrace,
                        caller_cap_dac_override,
                        caller_cap_dac_read_search,
                        process_graph: resolved.process_graph,
                        executable_path: carrick_vfs::LazyField::new(&exec_path_provider),
                        task_comm: carrick_vfs::LazyField::new(&task_comm_provider),
                        target_process: carrick_vfs::LazyField::from_value(resolved.target_process),
                        target_syscall: carrick_vfs::LazyField::from_value(resolved.target_syscall),
                        ..Default::default()
                    };
                    return self.open_vfs_handle(
                        sink,
                        m.vfs,
                        &m.full_path,
                        &ctx,
                        None,
                        path,
                        access,
                        flags,
                        create_mode,
                    );
                }
                let ctx = carrick_vfs::OpenContext {
                    guest_cpus,
                    guest_arch,
                    ruid: creds.ruid,
                    euid: creds.euid,
                    suid: creds.suid,
                    fsuid: creds.fsuid,
                    rgid: creds.rgid,
                    egid: creds.egid,
                    sgid: creds.sgid,
                    fsgid: creds.fsgid,
                    ..Default::default()
                };
                return self.open_vfs_handle(
                    sink,
                    m.vfs,
                    &m.full_path,
                    &ctx,
                    None,
                    path,
                    access,
                    flags,
                    create_mode,
                );
            }
        };
        let native_guest_va = self.page_geometry().native_geometry().is_some();
        let runtime_endpoint_container = Some(context.container().id());
        let identity = self.synthetic_proc_identity(context);
        let hvpatch_process = self.hvpatch_process();
        // On ARM, `carrick-el1-linux/src/dispatch.rs` forwards root `openat`
        // to the host (`OpenSink::Task`), while CLONE_THREAD workers and
        // ring-born children live in the zone tables. Share the authoritative
        // zone resolver with `OpenSink::Native` for thread `stat`/`syscall`.
        let zone_request = if m.vfs.open_with_native_zone(&m.full_path) {
            crate::vfs::proc::parse_native_proc_thread_request(&m.full_path)
        } else {
            None
        };
        let zone_owner = zone_request
            .is_some()
            .then(|| context.kernel().existing_ipc())
            .flatten();
        let zone_waiter = zone_request
            .is_some()
            .then(|| context.thread().control_slot().zone_record())
            .flatten();
        let host_caller = zone_request.and_then(|_| {
            let visible_pid = crate::namespace::pid::ns_visible_task_pid(context.task())?;
            let internal_pid = u32::try_from(context.task().key().id.raw()).ok()?;
            let namespace = context
                .task()
                .pid_ns_region()
                .and_then(|region| region.visible_domain())
                .unwrap_or_else(carrick_el1_abi::VisibleNamespace::unmapped);
            Some(HostCallerZone {
                namespace,
                container: context.container().id(),
                visible_pid,
                internal_pid,
                mm: context.shared().mm().id().raw(),
            })
        });
        let zone_authoritative = zone_request.is_some()
            && (carrick_el1_abi::zone_tables().is_some()
                || zone_owner
                    .as_ref()
                    .and_then(|owner| owner.carrier_zone())
                    .is_some()
                || context.kernel().carrier_zone().is_some());
        let process_graph = hvpatch_process.is_some() || zone_authoritative;
        let target_pid = path
            .strip_prefix("/proc/")
            .and_then(|rest| rest.split('/').next())
            .and_then(|component| component.parse::<u32>().ok());

        let exec_path_provider = || Some(std::borrow::Cow::Borrowed(exec_path.as_str()));
        let argv_provider = || Some(std::borrow::Cow::Borrowed(argv.as_slice()));
        let task_comm_provider = || Some(std::borrow::Cow::Borrowed(task_comm.as_str()));
        let environ_provider = || Some(std::borrow::Cow::Borrowed(env.as_slice()));
        let guest_hostname_provider =
            || Some(std::borrow::Cow::Owned(context.task().uts_ns().nodename()));
        let open_fds_provider = || Some(std::borrow::Cow::Owned(self.open_fd_numbers()));
        let network_provider = || Some(std::borrow::Cow::Borrowed(&self.network.spec));
        let network_model_provider = || {
            Some(Arc::clone(&*context.task().net_ns().view()) as Arc<dyn carrick_vfs::FsNetworkView>)
        };
        let groups_provider = || Some(std::borrow::Cow::Owned(self.current_groups()));
        let signals_provider = || {
            let (sig_ignored, sig_caught, sig_shdpnd) = self.proc_status_signal_masks(context);
            (sig_ignored.raw(), sig_caught.raw(), sig_shdpnd.raw())
        };
        let oom_score_adj_provider = || {
            hvpatch_process.as_ref().map(|process| {
                std::borrow::Cow::Owned(
                    process
                        .kernel_graph()
                        .registry()
                        .oom_score_adj_by_pid_for_container(context.container().id())
                        .into_iter()
                        .filter_map(|(pid, value)| {
                            crate::namespace::pid::kernel_to_ns_for(context, pid)
                                .map(|pid| (pid, value))
                        })
                        .collect(),
                )
            })
        };
        let creds_ns_provider =
            || Some(Arc::new(context.task().creds_ns()) as Arc<dyn carrick_vfs::FsCaller>);
        let processes_provider = || {
            Self::synthetic_proc_processes(context, hvpatch_process.as_deref())
                .map(std::borrow::Cow::Owned)
        };
        let target_process_provider = || {
            let registry_record = (|| {
                let visible_pid = target_pid?;
                let internal_pid = crate::namespace::pid::ns_to_kernel_for(context, visible_pid)?;
                let task_id = i32::try_from(internal_pid).ok().and_then(|pid| {
                    carrick_personality_linux::identity::task_id_from_linux_pid(pid).ok()
                })?;
                let process = hvpatch_process.as_ref()?;
                let registry = process.kernel_graph().registry();
                if let Some(live) = registry
                    .live_process(task_id)
                    .filter(|live| live.container == context.container().id())
                {
                    let init = context.kernel().container_init(context.container().id())?;
                    return Self::synthetic_proc_process(context, registry, live, init)
                        .map(carrick_vfs::SyntheticProcRecord::Live);
                }
                registry
                    .exited_process(task_id)
                    .filter(|zombie| zombie.container == context.container().id())
                    .and_then(|zombie| {
                        let to_ns = |raw: i32| {
                            u32::try_from(raw).ok().and_then(|raw| {
                                crate::namespace::pid::kernel_to_ns_for(context, raw)
                            })
                        };
                        Some(carrick_vfs::SyntheticProcRecord::Zombie(
                            carrick_vfs::SyntheticProcZombie {
                                pid: to_ns(zombie.key.id.raw())?,
                                ppid: zombie
                                    .parent
                                    .and_then(|parent| to_ns(parent.id.raw()))
                                    .unwrap_or(1),
                                pgrp: zombie.namespace_process_group,
                                session: zombie.namespace_session,
                                comm: zombie.diagnostic_name,
                                user_cpu_us: u64::try_from(zombie.rusage.user_time.as_micros())
                                    .unwrap_or(u64::MAX),
                                system_cpu_us: u64::try_from(zombie.rusage.system_time.as_micros())
                                    .unwrap_or(u64::MAX),
                            },
                        ))
                    })
            })();
            if let Some(crate::vfs::proc::NativeProcThreadRequest::Stat { pid, tid }) = zone_request
                && zone_authoritative
            {
                let covered = match (&registry_record, tid) {
                    (Some(carrick_vfs::SyntheticProcRecord::Live(live)), Some(visible_tid)) => {
                        live.pid == pid && live.tids.contains(&visible_tid)
                    }
                    (Some(_), _) => true,
                    (None, _) => false,
                };
                if !covered {
                    return resolve_native_proc_thread_request(
                        context.kernel(),
                        zone_owner.as_deref(),
                        zone_waiter,
                        host_caller,
                        crate::vfs::proc::NativeProcThreadRequest::Stat { pid, tid },
                    )
                    .target_process;
                }
            }
            registry_record
        };
        let target_syscall_provider = || {
            let target = crate::vfs::proc::parse_proc_syscall_target(&m.full_path)?;
            if let Some(syscall) =
                resolve_task_proc_syscall(context, hvpatch_process.as_deref(), target)
            {
                return Some(syscall);
            }
            if !zone_authoritative {
                return None;
            }
            resolve_native_proc_thread_request(
                context.kernel(),
                zone_owner.as_deref(),
                zone_waiter,
                host_caller,
                crate::vfs::proc::NativeProcThreadRequest::Syscall(target),
            )
            .target_syscall
        };
        let threads_provider = || {
            self.synthetic_proc_threads(context, registry)
                .map(std::borrow::Cow::Owned)
        };
        let zombies_provider = || {
            hvpatch_process.as_ref().map(|process| {
                std::borrow::Cow::Owned(
                    process
                        .kernel_graph()
                        .registry()
                        .exited_processes_for_container(context.container().id())
                        .into_iter()
                        .filter_map(|zombie| {
                            let to_ns = |raw: i32| {
                                u32::try_from(raw).ok().and_then(|raw| {
                                    crate::namespace::pid::kernel_to_ns_for(context, raw)
                                })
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
                                    .unwrap_or(u64::MAX),
                                system_cpu_us: u64::try_from(zombie.rusage.system_time.as_micros())
                                    .unwrap_or(u64::MAX),
                            })
                        })
                        .collect::<Vec<_>>(),
                )
            })
        };
        let sysvipc_shm_provider = || Some(std::borrow::Cow::Owned(self.sysvipc_shm_table()));
        let sysvipc_sem_provider = || Some(std::borrow::Cow::Owned(self.sysvipc_sem_table()));
        let sysvipc_msg_provider = || Some(std::borrow::Cow::Owned(self.sysvipc_msg_table()));
        // /proc and other synthetic mounts render address-space state. Hold
        // alias exclusion across the complete snapshot so it cannot describe
        // stale VMA metadata while a host replacement is installing.
        // A busy memory owner renders nothing that reaches the guest: the
        // open installs no descriptor and reruns (see `open_vfs_handle`).
        let memory_busy = std::cell::Cell::new(None);
        let mem_provider = || {
            let mem = self.mem_snapshot();
            let memory = mem.proc_memory().unwrap_or_else(|busy| {
                memory_busy.set(Some(busy));
                super::mem::anonymous::ProcMemory::default()
            });
            carrick_vfs::OpenContextMemorySnapshot {
                auxv: std::borrow::Cow::Owned(mem.linux_auxv_image.clone()),
                address_space_regions: memory.regions.map(std::borrow::Cow::Owned),
                locked_memory: std::borrow::Cow::Owned(memory.locked),
                brk_current: memory.brk_current,
                mmap_next: memory.mmap_next,
                heap_base: mem.layout.heap_base,
            }
        };
        let caller_caps = context.task().caps();
        let ctx = carrick_vfs::OpenContext {
            guest_cpus: Some(context.kernel().guest_cpus()),
            timerslack_ns,
            guest_arch,
            native_guest_va,
            ruid: creds.ruid,
            euid: creds.euid,
            suid: creds.suid,
            fsuid: creds.fsuid,
            rgid: creds.rgid,
            egid: creds.egid,
            sgid: creds.sgid,
            fsgid: creds.fsgid,
            caller_cap_sys_ptrace: caller_caps
                .has_effective(crate::namespace::process::CAP_SYS_PTRACE),
            caller_cap_dac_override: caller_caps
                .has_effective(crate::namespace::process::CAP_DAC_OVERRIDE),
            caller_cap_dac_read_search: caller_caps
                .has_effective(crate::namespace::process::CAP_DAC_READ_SEARCH),
            runtime_endpoint_container,
            identity,
            process_graph,
            executable_path: carrick_vfs::LazyField::new(&exec_path_provider),
            argv: carrick_vfs::LazyField::new(&argv_provider),
            task_comm: carrick_vfs::LazyField::new(&task_comm_provider),
            guest_hostname: carrick_vfs::LazyField::new(&guest_hostname_provider),
            environ: carrick_vfs::LazyField::new(&environ_provider),
            open_fds: carrick_vfs::LazyField::new(&open_fds_provider),
            network: carrick_vfs::LazyField::new(&network_provider),
            network_model: carrick_vfs::LazyField::new(&network_model_provider),
            groups: carrick_vfs::LazyField::new(&groups_provider),
            signals: carrick_vfs::LazyField::new(&signals_provider),
            oom_score_adj: carrick_vfs::LazyField::new(&oom_score_adj_provider),
            creds_ns: carrick_vfs::LazyField::new(&creds_ns_provider),
            processes: carrick_vfs::LazyField::new(&processes_provider),
            target_process: carrick_vfs::LazyField::new(&target_process_provider),
            target_syscall: carrick_vfs::LazyField::new(&target_syscall_provider),
            threads: carrick_vfs::LazyField::new(&threads_provider),
            zombies: carrick_vfs::LazyField::new(&zombies_provider),
            sysvipc_shm: carrick_vfs::LazyField::new(&sysvipc_shm_provider),
            sysvipc_sem: carrick_vfs::LazyField::new(&sysvipc_sem_provider),
            sysvipc_msg: carrick_vfs::LazyField::new(&sysvipc_msg_provider),
            mem: carrick_vfs::LazyField::new(&mem_provider),
        };
        self.open_vfs_handle(
            sink,
            m.vfs,
            &m.full_path,
            &ctx,
            Some(&memory_busy),
            path,
            access,
            flags,
            create_mode,
        )
    }

    /// Open `full_path` on the mount that claimed `path` and install the
    /// handle it returns as the caller's new descriptor.
    #[allow(clippy::too_many_arguments)]
    fn open_vfs_handle(
        &self,
        sink: &mut OpenSink<'_>,
        vfs: &dyn carrick_vfs::Vfs,
        full_path: &str,
        ctx: &carrick_vfs::OpenContext<'_>,
        memory_busy: Option<&std::cell::Cell<Option<super::mem::ObservationBusy>>>,
        path: &str,
        access: u64,
        flags: u64,
        create_mode: u32,
    ) -> VfsOpenAttempt {
        let open_flags = LinuxOpenFlags::from_bits_retain(flags);
        let vfs_flags = carrick_vfs::OpenFlags {
            read: matches!(access, LINUX_O_RDONLY | LINUX_O_RDWR),
            write: matches!(access, LINUX_O_WRONLY | LINUX_O_RDWR),
            nonblock: open_flags.contains(LinuxOpenFlags::NONBLOCK),
            cloexec: open_flags.contains(LinuxOpenFlags::CLOEXEC),
            append: open_flags.contains(LinuxOpenFlags::APPEND),
            trunc: open_flags.contains(LinuxOpenFlags::TRUNC),
            create: open_flags.contains(LinuxOpenFlags::CREAT),
            excl: open_flags.contains(LinuxOpenFlags::EXCL),
            directory: open_flags.contains(LinuxOpenFlags::DIRECTORY),
            nofollow: open_flags.contains(LinuxOpenFlags::NOFOLLOW),
            mode: create_mode,
        };
        if vfs_flags.trunc {
            crate::el1_delegation::recall_vfs_path(vfs, full_path);
        }
        // A mount's ENOSYS means "not mine, fall through"; one the host size
        // door answered is the call's own refusal (#1338 A1).
        let (opened, fenced) =
            carrick_vfs::host_size::fenced_during(|| vfs.open(full_path, vfs_flags, ctx));
        // The render observed a busy memory owner: whatever it produced is
        // not an answer. Install nothing; the open reruns on the release.
        if let Some(busy) = memory_busy.and_then(std::cell::Cell::take) {
            if let Ok(carrick_vfs::VfsHandle::HostFd { host_fd, .. }) = opened {
                // SAFETY: the mount just opened this fd for this call alone.
                unsafe { libc::close(host_fd) };
            }
            return VfsOpenAttempt::OwnerBusy(busy);
        }
        let handle = match opened {
            Ok(h) => h,
            Err(errno) if errno == LINUX_ENOSYS && !fenced => {
                return VfsOpenAttempt::FallThrough;
            }
            Err(errno) => {
                return VfsOpenAttempt::Errno(errno);
            }
        };
        let mount_fs_id = vfs.fs_identity();
        match handle {
            carrick_vfs::VfsHandle::HostFd {
                host_fd,
                is_read_end,
                status_flags,
            } => {
                crate::dispatch::net::set_host_nonblocking(host_fd);
                // A VFS-served (e.g. bind-mounted) REGULAR file must become a
                // seekable HostFile, not a HostPipe — otherwise lseek/pread-at-
                // offset and sendfile/splice reject it (EINVAL), since a pipe
                // isn't seekable. Only genuine streams (devices, fifos) stay
                // HostPipe. fstat the real fd to decide.
                let mut st: libc::stat = unsafe { std::mem::zeroed() };
                let write_kind = if unsafe { libc::fstat(host_fd, &mut st) } == 0 {
                    HostWriteKind::from_host_mode(st.st_mode)
                } else {
                    HostWriteKind::Other
                };
                let is_regular = write_kind == HostWriteKind::RegularFile;
                let inode = carrick_vfs::InodeIdentity::new(st.st_dev as u64, st.st_ino as u64);
                let base = OpenDescriptionBase::new(status_flags as u64)
                    .with_fs_identity(mount_fs_id)
                    .with_inode(inode);
                let description = if is_regular {
                    OpenDescription::HostFile {
                        host_fd: HostFdRef::new(host_fd),
                        metadata: carrick_vfs::rootfs::RootFsMetadata {
                            path: std::path::PathBuf::from(path),
                            kind: RootFsEntryKind::File,
                            mode: (st.st_mode & 0o7777) as u32,
                            size: st.st_size.max(0) as usize,
                        },
                        base,
                        writable: !is_read_end,
                    }
                } else {
                    OpenDescription::HostPipe {
                        // A VFS host stream (e.g. /dev/null, a chardev) has no
                        // separate pipe peer; the host inode is a unique id.
                        pipe_id: host_inode_pipe_id(host_fd),
                        host_fd: HostFdRef::new(host_fd),
                        is_read_end,
                        base,
                        pty: None,
                        // A VFS stream opened O_RDWR must serve BOTH directions
                        // (mirrors the O_RDWR FIFO open above). DevVfs encodes
                        // only `is_read_end = !write`, so an O_RDWR /dev/null —
                        // exactly what CPython's subprocess DEVNULL opens —
                        // came back write-only and the spawned child's
                        // `sys.stdin.read()` EBADFed (test_subprocess
                        // test_stdin_devnull's child traceback; Docker reads
                        // EOF). Shared with HVF: same latent gap there.
                        bidirectional: access == LINUX_O_RDWR,
                        write_kind,
                        stdio_stream: None,
                    }
                };
                let description_status_flags = access | (flags & !LINUX_O_CLOEXEC);
                let open_file =
                    crate::dispatch::fd_table::OpenFile::from_open_description_with_status_flags(
                        Arc::new(RwLock::new(description)),
                        description_status_flags,
                        linux_fd_flags_from_open_flags(flags),
                    );
                match self.install_opened(sink, open_file) {
                    Ok(installed) => VfsOpenAttempt::Installed(installed),
                    Err(e) => VfsOpenAttempt::Errno(e),
                }
            }
            carrick_vfs::VfsHandle::SyntheticDevice { kind, status_flags } => {
                let status = ((status_flags as u64) | flags) & !LINUX_O_CLOEXEC;
                let open_file =
                    crate::dispatch::fd_table::OpenFile::from_open_description_with_status_flags(
                        Arc::new(RwLock::new(OpenDescription::SyntheticDevice {
                            kind,
                            base: OpenDescriptionBase::new(status).with_fs_identity(mount_fs_id),
                        })),
                        status,
                        linux_fd_flags_from_open_flags(flags),
                    );
                match self.install_opened(sink, open_file) {
                    Ok(InstalledFd::Host(new_fd)) => {
                        self.record_fd_open_path(new_fd, kind.as_str().to_string());
                        VfsOpenAttempt::Installed(InstalledFd::Host(new_fd))
                    }
                    Ok(ring) => VfsOpenAttempt::Installed(ring),
                    Err(e) => VfsOpenAttempt::Errno(e),
                }
            }
            carrick_vfs::VfsHandle::VirtualConsole {
                console,
                status_flags,
            } => {
                let status = ((status_flags as u64) | flags) & !LINUX_O_CLOEXEC;
                let open_file =
                    crate::dispatch::fd_table::OpenFile::from_open_description_with_status_flags(
                        Arc::new(RwLock::new(OpenDescription::VirtualConsole {
                            base: OpenDescriptionBase::new(status),
                            console,
                        })),
                        status,
                        linux_fd_flags_from_open_flags(flags),
                    );
                match self.install_opened(sink, open_file) {
                    Ok(InstalledFd::Host(new_fd)) => {
                        self.record_fd_open_path(new_fd, "/dev/tty0".to_string());
                        VfsOpenAttempt::Installed(InstalledFd::Host(new_fd))
                    }
                    Ok(ring) => VfsOpenAttempt::Installed(ring),
                    Err(e) => VfsOpenAttempt::Errno(e),
                }
            }
            carrick_vfs::VfsHandle::Bytes {
                path,
                contents,
                status_flags,
                origin,
            } => {
                let status = ((status_flags as u64) | flags) & !LINUX_O_CLOEXEC;
                let open_file =
                    crate::dispatch::fd_table::OpenFile::from_open_description_with_status_flags(
                        Arc::new(RwLock::new(OpenDescription::SyntheticFile {
                            path,
                            contents,
                            offset: 0,
                            origin,
                            base: OpenDescriptionBase::new(status).with_fs_identity(mount_fs_id),
                        })),
                        status,
                        linux_fd_flags_from_open_flags(flags),
                    );
                match self.install_opened(sink, open_file) {
                    Ok(installed) => VfsOpenAttempt::Installed(installed),
                    Err(e) => VfsOpenAttempt::Errno(e),
                }
            }
            carrick_vfs::VfsHandle::Pty {
                host_fd,
                pts_index,
                is_master,
                status_flags,
            } => {
                crate::dispatch::net::set_host_nonblocking(host_fd);
                let status = status_flags as u64;
                let open_file =
                    crate::dispatch::fd_table::OpenFile::from_open_description_with_status_flags(
                        Arc::new(RwLock::new(OpenDescription::HostPipe {
                            // A pty end's host inode is a unique id (FASYNC is not
                            // exercised on ptys).
                            pipe_id: host_inode_pipe_id(host_fd),
                            host_fd: HostFdRef::new(host_fd),
                            // A pty end is bidirectional; route reads and
                            // writes through the host fd like /dev/null.
                            is_read_end: true,
                            base: OpenDescriptionBase::new(status).with_fs_identity(mount_fs_id),
                            pty: Some(crate::vfs::PtyRole {
                                index: pts_index,
                                is_master,
                            }),
                            // pty bidirectionality is already expressed by `pty`.
                            bidirectional: false,
                            write_kind: HostWriteKind::Other,
                            stdio_stream: None,
                        })),
                        status,
                        linux_fd_flags_from_open_flags(flags),
                    );
                // Remember where this pty's MASTER lives. The slave's close
                // path has to rescue the master's queued bytes before Darwin
                // destroys them, and it cannot look the master up through the
                // file table from inside the close (see
                // `dispatch::pty_registry`).
                // `open_needs_caller_task` refused a native caller before
                // the mount opened a terminal; never register one for it.
                if sink.context().is_none() {
                    // The description owns the host fd: dropping it closes.
                    drop(open_file);
                    let _ = sink.refuse_native();
                    return VfsOpenAttempt::Errno(LINUX_ENOSYS);
                }
                if is_master {
                    crate::dispatch::pty_registry::register_master(
                        pts_index,
                        host_fd,
                        &open_file.description,
                    );
                }
                match self.install_opened(sink, open_file) {
                    Ok(InstalledFd::Host(new_fd)) => {
                        self.record_fd_open_path(new_fd, path.to_string());
                        VfsOpenAttempt::Installed(InstalledFd::Host(new_fd))
                    }
                    Ok(ring) => VfsOpenAttempt::Installed(ring),
                    Err(e) => VfsOpenAttempt::Errno(e),
                }
            }
            carrick_vfs::VfsHandle::Directory {
                path,
                entries,
                status_flags,
            } => {
                // Convert synthetic VFS DirEnt entries into the RootFsDirEntry
                // shape that OpenDescription::Directory + getdents64 expects.
                let rootfs_entries: Vec<RootFsDirEntry> = entries
                    .into_iter()
                    .map(|e| {
                        let kind = match e.kind {
                            carrick_vfs::EntryKind::Directory => RootFsEntryKind::Directory,
                            carrick_vfs::EntryKind::Symlink => RootFsEntryKind::Symlink,
                            carrick_vfs::EntryKind::CharDevice => RootFsEntryKind::CharDevice,
                            carrick_vfs::EntryKind::Fifo => RootFsEntryKind::Fifo,
                            carrick_vfs::EntryKind::Socket => RootFsEntryKind::Socket,
                            carrick_vfs::EntryKind::File => RootFsEntryKind::File,
                        };
                        RootFsDirEntry {
                            name: e.name.clone(),
                            metadata: RootFsMetadata {
                                path: std::path::Path::new(&path).join(&e.name).to_path_buf(),
                                kind,
                                mode: 0o666,
                                size: 0,
                            },
                            ino: 0,
                        }
                    })
                    .collect();
                // A VFS mount answers `readdir` from its OWN view, which cannot
                // know about mounts layered inside it: `DevVfs` owns `/dev` and
                // has no idea `/dev/shm` is a separate bind mount, so `shm`
                // resolved and opened but never appeared in `readdir("/dev")`
                // (`vfs_mount_rw` `parent_readdir_has_mount`). The rootfs
                // listing path already injects mount children; do the same for
                // synthetic mounts so a mount point is listed by whichever
                // filesystem owns its parent.
                let mut rootfs_entries = rootfs_entries;
                self.inject_mount_dir_entries(&path, &mut rootfs_entries);
                let metadata = RootFsMetadata {
                    path: std::path::Path::new(&path).to_path_buf(),
                    kind: RootFsEntryKind::Directory,
                    mode: 0o755,
                    size: 0,
                };
                let status = status_flags as u64;
                let open_file =
                    crate::dispatch::fd_table::OpenFile::from_open_description_with_status_flags(
                        Arc::new(RwLock::new(OpenDescription::Directory {
                            path,
                            metadata,
                            listing: DirListing::Fixed(rootfs_entries),
                            offset: 0,
                            base: OpenDescriptionBase::new(status).with_fs_identity(mount_fs_id),
                            // VFS-mount (synthetic) directories never take the
                            // trusted host-dirfd lane.
                            trusted_host_dir: None,
                        })),
                        status,
                        linux_fd_flags_from_open_flags(flags),
                    );
                match self.install_opened(sink, open_file) {
                    Ok(installed) => VfsOpenAttempt::Installed(installed),
                    Err(e) => VfsOpenAttempt::Errno(e),
                }
            }
            carrick_vfs::VfsHandle::InMemoryFile {
                path,
                contents,
                status_flags,
                writable,
                max_size,
            } => {
                let status = ((status_flags as u64) | flags) & !LINUX_O_CLOEXEC;
                let inode = carrick_vfs::InodeIdentity::new(
                    0,
                    super::inode_for_path(std::path::Path::new(&path)),
                );
                let open_file =
                    crate::dispatch::fd_table::OpenFile::from_open_description_with_status_flags(
                        Arc::new(RwLock::new(OpenDescription::InMemoryFile {
                            path: path.clone(),
                            contents,
                            offset: 0,
                            writable,
                            max_size,
                            base: OpenDescriptionBase::new(status)
                                .with_fs_identity(mount_fs_id)
                                .with_inode(inode),
                        })),
                        status,
                        linux_fd_flags_from_open_flags(flags),
                    );
                match self.install_opened(sink, open_file) {
                    Ok(InstalledFd::Host(new_fd)) => {
                        self.record_fd_open_path(new_fd, path);
                        VfsOpenAttempt::Installed(InstalledFd::Host(new_fd))
                    }
                    Ok(ring) => VfsOpenAttempt::Installed(ring),
                    Err(e) => VfsOpenAttempt::Errno(e),
                }
            }
        }
    }

    fn openat2_checked_path<'p>(
        &self,
        context: &crate::kernel::KernelContext,
        dirfd: u64,
        path: &'p str,
        resolve: u64,
    ) -> Result<std::borrow::Cow<'p, str>, LinuxErrno> {
        const RESOLVE_NO_XDEV: u64 = 0x01;
        const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
        const RESOLVE_NO_SYMLINKS: u64 = 0x04;
        const RESOLVE_BENEATH: u64 = 0x08;
        const RESOLVE_IN_ROOT: u64 = 0x10;

        if resolve == 0 {
            return Ok(std::borrow::Cow::Borrowed(path));
        }

        let anchor = self.openat2_anchor_for_dirfd(dirfd)?;
        let effective_path = if resolve & RESOLVE_IN_ROOT != 0 {
            std::borrow::Cow::Owned(Self::openat2_in_root_path(&anchor, path))
        } else {
            std::borrow::Cow::Borrowed(path)
        };

        if resolve & RESOLVE_BENEATH != 0 {
            if Path::new(path).is_absolute() {
                return Err(crate::linux_abi::LINUX_EXDEV);
            }
            let resolved = self.resolve_at_path(dirfd, path)?;
            if !path_is_under_or_equal(&resolved, &anchor) {
                return Err(crate::linux_abi::LINUX_EXDEV);
            }
        }

        if resolve & RESOLVE_NO_XDEV != 0
            && self.openat2_crosses_vfs_mount(&anchor, effective_path.as_ref())
        {
            return Err(crate::linux_abi::LINUX_EXDEV);
        }

        if resolve & (RESOLVE_NO_MAGICLINKS | RESOLVE_NO_SYMLINKS) != 0
            && self.openat2_touches_magic_link(context, &anchor, effective_path.as_ref())
        {
            return Err(crate::linux_abi::LINUX_ELOOP);
        }

        if resolve & RESOLVE_NO_SYMLINKS != 0
            && self.openat2_touches_symlink(&anchor, effective_path.as_ref())?
        {
            return Err(crate::linux_abi::LINUX_ELOOP);
        }

        Ok(effective_path)
    }

    fn openat2_in_root_path(anchor: &str, path: &str) -> String {
        let mut components: Vec<String> = anchor
            .split('/')
            .filter(|component| !component.is_empty() && *component != ".")
            .map(str::to_owned)
            .collect();
        let root_depth = components.len();
        for component in path.split('/') {
            match component {
                "" | "." => {}
                ".." if components.len() > root_depth => {
                    components.pop();
                }
                ".." => {}
                component => components.push(component.to_owned()),
            }
        }
        if components.is_empty() {
            "/".to_owned()
        } else {
            format!("/{}", components.join("/"))
        }
    }

    pub(in crate::dispatch) fn openat2_anchor_for_dirfd(
        &self,
        dirfd: u64,
    ) -> Result<String, LinuxErrno> {
        let dirfd = (dirfd as i32) as i64 as u64;
        if dirfd == LINUX_AT_FDCWD {
            return Ok(self.cwd());
        }
        match self.open_file(dirfd as i32).as_ref() {
            Some(open_file) => {
                match crate::kernel::FileDescription::inspect(&open_file.description).as_deref() {
                    Some(OpenDescription::Directory { path, .. }) => {
                        if self.layered_metadata(path).is_err() {
                            Err(LINUX_ENOENT)
                        } else {
                            Ok(path.clone())
                        }
                    }
                    _ => Err(LINUX_ENOTDIR),
                }
            }
            None if self.fd_is_valid(dirfd as i32) => Err(LINUX_ENOTDIR),
            None => Err(LINUX_EBADF),
        }
    }

    fn openat2_absolute_walk_path(&self, anchor: &str, path: &str) -> String {
        if Path::new(path).is_absolute() {
            join_rootfs_path("/", path)
        } else {
            join_rootfs_path(anchor, path)
        }
    }

    fn openat2_crosses_vfs_mount(&self, anchor: &str, path: &str) -> bool {
        let abs = self.openat2_absolute_walk_path(anchor, path);
        let mut prefix = String::new();
        for comp in abs.split('/').filter(|c| !c.is_empty() && *c != ".") {
            if comp == ".." {
                if let Some(pos) = prefix.rfind('/') {
                    prefix.truncate(pos);
                } else {
                    prefix.clear();
                }
                continue;
            }
            prefix.push('/');
            prefix.push_str(comp);
            if self.fs.vfs_mounts.resolve(&prefix).is_some() {
                return true;
            }
        }
        false
    }

    fn openat2_touches_magic_link(
        &self,
        context: &crate::kernel::KernelContext,
        anchor: &str,
        path: &str,
    ) -> bool {
        let abs = self.openat2_absolute_walk_path(anchor, path);
        let visible_self = proc_visible_self(context);
        let mut prefix = String::new();
        for comp in abs.split('/').filter(|c| !c.is_empty() && *c != ".") {
            if comp == ".." {
                if let Some(pos) = prefix.rfind('/') {
                    prefix.truncate(pos);
                } else {
                    prefix.clear();
                }
                continue;
            }
            prefix.push('/');
            prefix.push_str(comp);
            if proc_self_fd_number(&prefix, visible_self).is_some()
                || proc_self_magic_link(&prefix, visible_self).is_some()
                || proc_ns_link(&prefix).is_some()
            {
                return true;
            }
        }
        false
    }

    fn openat2_touches_symlink(&self, anchor: &str, path: &str) -> Result<bool, LinuxErrno> {
        let abs = self.openat2_absolute_walk_path(anchor, path);
        let mut prefix = String::new();
        for comp in abs.split('/').filter(|c| !c.is_empty() && *c != ".") {
            if comp == ".." {
                if let Some(pos) = prefix.rfind('/') {
                    prefix.truncate(pos);
                } else {
                    prefix.clear();
                }
                continue;
            }
            prefix.push('/');
            prefix.push_str(comp);
            match self.layered_lstat(&prefix) {
                Ok(md) if md.kind == RootFsEntryKind::Symlink => return Ok(true),
                Ok(_) => {}
                Err(errno) if errno == LINUX_ENOENT => {}
                Err(errno) => return Err(errno),
            }
        }
        Ok(false)
    }

    /// The open description for an existing rootfs object `open_for_dispatch`
    /// returned: the single constructor shared by the dispatcher's open and
    /// the native host-file venue's open. `write_intent` is a write-access or
    /// `O_CREAT` request, which a directory refuses with EISDIR.
    pub(in crate::dispatch) fn description_for_existing(
        &self,
        existing: carrick_vfs::vfs::rootfs::OpenDispatchResult,
        path: String,
        flags: u64,
        want_trunc: bool,
        write_intent: bool,
    ) -> Result<OpenDescription, LinuxErrno> {
        Ok(match existing {
            carrick_vfs::vfs::rootfs::OpenDispatchResult::File {
                metadata,
                contents,
                writable,
            } => {
                let inode = carrick_vfs::InodeIdentity::new(
                    0,
                    super::inode_for_path(std::path::Path::new(&path)),
                );
                OpenDescription::File {
                    path,
                    metadata,
                    contents: FileContents::dense(contents),
                    offset: 0,
                    base: OpenDescriptionBase::new(flags & !LINUX_O_CLOEXEC).with_inode(inode),
                    writable,
                }
            }
            carrick_vfs::vfs::rootfs::OpenDispatchResult::RootFsBackedFile {
                metadata,
                contents,
                object,
                writable,
            } => {
                let source = object.map(|object| {
                    crate::dispatch::executable_authority::ExecSource::shared_object(
                        object,
                        path.clone(),
                    )
                });
                let inode = carrick_vfs::InodeIdentity::new(
                    0,
                    super::inode_for_path(std::path::Path::new(&path)),
                );
                OpenDescription::File {
                    path,
                    metadata,
                    contents: FileContents::shared_backed(
                        contents.base,
                        contents.dirty,
                        contents.len,
                    ),
                    offset: 0,
                    base: OpenDescriptionBase::new(flags & !LINUX_O_CLOEXEC)
                        .with_inode(inode)
                        .with_exec_source(source),
                    writable,
                }
            }
            carrick_vfs::vfs::rootfs::OpenDispatchResult::HostFile {
                host_fd,
                metadata,
                writable,
                guest_ino,
                source,
            } => {
                debug_assert!(crate::dispatch::net::host_fd_is_nonblocking(host_fd));
                // The opener's layer travels with the descriptor (#3963): an
                // immutable-lower fd stays read-only by type.
                let (host_fd_ref, inode) = HostFdRef::adopt_with_identity(host_fd, source);
                if want_trunc && let Some(inode) = inode {
                    self.fs.reset_host_sparse_extents_for_inode(inode, 0);
                    self.fs.rootfs_vfs.invalidate_host_inode(inode);
                }
                let base = self.attach_host_file_identity(
                    OpenDescriptionBase::new(flags & !LINUX_O_CLOEXEC),
                    inode,
                    guest_ino,
                );
                OpenDescription::HostFile {
                    host_fd: host_fd_ref,
                    metadata,
                    base,
                    writable,
                }
            }
            carrick_vfs::vfs::rootfs::OpenDispatchResult::Directory { metadata } => {
                // A directory can never be the target of a write-intent open
                // (O_WRONLY/O_RDWR) nor of an O_CREAT open — Linux returns
                // EISDIR in both cases (a directory is never "created" by
                // open(), and its dentry rejects write access). O_RDONLY
                // without O_CREAT still yields a readable directory fd.
                if write_intent || want_trunc {
                    return Err(LINUX_EISDIR);
                }
                OpenDescription::Directory {
                    path,
                    metadata,
                    listing: DirListing::Pending,
                    offset: 0,
                    base: OpenDescriptionBase::new(flags & !LINUX_O_CLOEXEC),
                    // The trusted lane (`try_open_trusted_dir`) already
                    // declined this open (mount/inotify/backend), so the
                    // description keeps the historical untrusted model.
                    trusted_host_dir: None,
                }
            }
            carrick_vfs::vfs::rootfs::OpenDispatchResult::NotFoundCreate => {
                return Err(LINUX_ENOENT);
            }
        })
    }

    define_syscall! {
        fn openat(this, cx, dirfd: u64, pathname: GuestPtr, flags: u64, mode: u64) {

            let pathname = pathname.0;
            this.open_at_path(cx, dirfd, pathname, flags, mode)

        }

        fn openat2(this, cx, dirfd: u64, pathname: GuestPtr, how: GuestPtr, size: u64) {

            let how_address = how.0;
            let arg0 = dirfd;
            let arg1 = pathname.0;
            // copy_struct_from_user semantics for `open_how`:
            //  - size < sizeof(open_how) (incl. 0) → EINVAL (openat203 invalid-size-zero);
            //  - size > sizeof: the trailing bytes are forward-compat padding —
            //    they must be readable (else EFAULT, openat203 invalid-size-big)
            //    and all zero (else E2BIG, invalid-size-big-with-pad); zero pad
            //    is accepted (openat201 case 15 uses sizeof+8 with zero pad).
            if size < LINUX_OPEN_HOW_SIZE {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            }
            if size > LINUX_OPEN_HOW_SIZE {
                let pad_len = (size - LINUX_OPEN_HOW_SIZE) as usize;
                match (*cx.memory).read_bytes(how_address + LINUX_OPEN_HOW_SIZE, pad_len) {
                    Ok(pad) => {
                        if pad.iter().any(|&b| b != 0) {
                            return Ok(DispatchOutcome::errno(LINUX_E2BIG));
                        }
                    }
                    Err(_) => return Ok(DispatchOutcome::errno(LINUX_EFAULT)),
                }
            }
            let how = read_open_how(&*cx.memory, how_address)?;
            // open_how validation, matching the kernel's build_open_how():
            //  - mode must be within 0o7777 (openat203 invalid-mode: mode=-1);
            //  - mode may be nonzero only when creating (openat203 invalid-flags:
            //    mode set without O_CREAT/O_TMPFILE → EINVAL);
            //  - resolve may carry only known RESOLVE_* bits (openat203
            //    invalid-resolve: resolve=-1 → EINVAL).
            let mode = how.mode;
            let flags = how.flags;
            let resolve = how.resolve;
            if flags & !LinuxOpenFlags::SUPPORTED_MASK != 0 {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            }
            if flags & crate::linux_abi::LINUX_O_PATH != 0 {
                let path_allowed = crate::linux_abi::LINUX_O_PATH
                    | LINUX_O_DIRECTORY
                    | crate::linux_abi::LINUX_O_NOFOLLOW
                    | LINUX_O_CLOEXEC;
                if flags & !path_allowed != 0 {
                    return Ok(DispatchOutcome::errno(LINUX_EINVAL));
                }
            }
            if mode & !0o7777 != 0 {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            }
            if mode != 0 && flags & (LINUX_O_CREAT | crate::linux_abi::LINUX_O_TMPFILE) == 0 {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            }
            // RESOLVE_{NO_XDEV,NO_MAGICLINKS,NO_SYMLINKS,BENEATH,IN_ROOT,CACHED}.
            const VALID_RESOLVE: u64 = 0x3f;
            if resolve & !VALID_RESOLVE != 0 {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            }
            let path = read_guest_c_string(&*cx.memory, arg1)?;
            let path = match this.openat2_checked_path(cx.kernel, arg0, &path, resolve) {
                Ok(path) => path,
                Err(errno) => return Ok(DispatchOutcome::errno(errno)),
            };
            let outcome = this.open_at_path_string(
                cx.kernel,
                cx.thread.as_ref().map(|thread| thread.registry),
                OpenAtArgs {
                    dirfd: arg0,
                    path: path.as_ref(),
                    flags,
                    mode,
                },
                cx.reporter,
            )?;
            this.enter_zone_at_open(&outcome);
            Ok(outcome)

        }

        fn memfd_create(this, cx, name: GuestPtr, flags: u64) {
            // memfd_create(name, flags): an anonymous in-memory file. macOS has
            // no memfd, so model it as an unlinked, writable in-memory File
            // (same shape as O_TMPFILE). MFD_CLOEXEC → FD_CLOEXEC;
            // MFD_ALLOW_SEALING is accepted (fcntl F_ADD_SEALS sealing itself is
            // a separate follow-up — that's what gates memfd_create01).
            let allowed = if flags & LINUX_MFD_HUGETLB != 0 {
                LinuxMemfdFlags::KNOWN_MASK | LinuxMemfdFlags::HUGE_BITS
            } else {
                LinuxMemfdFlags::KNOWN_MASK
            };
            // Linux validates the flags BEFORE the name (LTP memfd_create02
            // passes a valid name with bad flags and still expects EINVAL).
            if flags & !allowed != 0 {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            }
            // The name is bounded by MFD_NAME_MAX_LEN (256 − len("memfd:") − 1 =
            // 249): a NULL/unmapped pointer → EFAULT; no NUL within 250 bytes →
            // EINVAL (name too long). read_guest_c_string can't be reused — it
            // caps at PATH_MAX and returns ENAMETOOLONG, not the memfd EINVAL.
            const MFD_NAME_MAX_LEN: usize = 249;
            let memory = &*cx.memory;
            let mut name_bytes = Vec::new();
            let mut terminated = false;
            for off in 0..=MFD_NAME_MAX_LEN {
                let Some(addr) = name.0.checked_add(off as u64) else {
                    return Ok(DispatchOutcome::errno(LINUX_EFAULT));
                };
                let byte = match memory.read_bytes(addr, 1) {
                    Ok(b) => b[0],
                    Err(_) => return Ok(DispatchOutcome::errno(LINUX_EFAULT)),
                };
                if byte == 0 {
                    terminated = true;
                    break;
                }
                name_bytes.push(byte);
            }
            if !terminated {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            }
            let reservation = match this.reserve_slot_at_or_above(0) {
                Ok(res) => res,
                Err(errno) => return Ok(DispatchOutcome::errno(errno)),
            };
            let name = String::from_utf8_lossy(&name_bytes).into_owned();
            let path = format!("/memfd:{name}");
            // Every memfd supports the sealing API. With MFD_ALLOW_SEALING the
            // initial seal set is empty; without it F_SEAL_SEAL is preset so no
            // seals can ever be added (F_ADD_SEALS → EPERM) while F_GET_SEALS
            // still succeeds. (memfd_create01)
            let Some(memfd_flags) =
                LinuxMemfdFlags::from_bits(flags & LinuxMemfdFlags::KNOWN_MASK)
            else {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            };
            let initial_seals = if memfd_flags.contains(LinuxMemfdFlags::ALLOW_SEALING) {
                carrick_abi::LinuxMemfdSeals::empty().bits()
            } else {
                carrick_abi::LinuxMemfdSeals::SEAL.bits()
            };
            // A memfd is opened O_RDWR (memfd_create(2)); F_ADD_SEALS requires
            // the description carry write access (FMODE_WRITE).
            let common = Arc::new(crate::kernel::DescriptionCommon::new(LINUX_O_RDWR));
            common.set_seals(Some(initial_seals));
            // The bytes live in an unlinked host regular file rather than a
            // carrick-private buffer: a memfd's defining use is `MAP_SHARED`
            // (shared memory across fork, ring buffers, dmabuf-style
            // exchange), where every mapping and every fd read/write must see
            // one set of pages. Only a host inode gives a guest mapping a live
            // view; an in-memory buffer can only be snapshotted into a mapping.
            let Some(host_file) = super::fd_table::create_unlinked_host_file("memfd") else {
                return Ok(DispatchOutcome::errno(LINUX_ENOMEM));
            };
            use std::os::fd::AsRawFd;
            let mut st: libc::stat = unsafe { core::mem::zeroed() };
            let inode = if unsafe { libc::fstat(host_file.as_raw_fd(), &mut st) } == 0 {
                Some(carrick_vfs::InodeIdentity::new(
                    st.st_dev as u64,
                    st.st_ino as u64,
                ))
            } else {
                None
            };
            let mut base = OpenDescriptionBase::new(0)
                .with_fs_identity(carrick_vfs::FsIdentity::Tmpfs);
            if let Some(inode) = inode {
                base = base.with_inode(inode);
            }
            let description = OpenDescription::File {
                metadata: RootFsMetadata {
                    path: Path::new(&path).to_path_buf(),
                    kind: RootFsEntryKind::File,
                    mode: 0o777,
                    size: 0,
                },
                path,
                contents: FileContents::host_backed(host_file),
                offset: 0,
                base,
                writable: true,
            };
            let fd_flags = if memfd_flags.contains(LinuxMemfdFlags::CLOEXEC) {
                LINUX_FD_CLOEXEC
            } else {
                0
            };
            let open_file = crate::dispatch::fd_table::OpenFile::from_open_description_with_common(
                Arc::new(RwLock::new(description)),
                common,
                fd_flags,
            );
            let fd = match this.install_reserved_fd(reservation, open_file) {
                Ok(fd) => fd,
                Err(e) => return Ok(DispatchOutcome::errno(e)),
            };
            Ok(DispatchOutcome::returned_i32(fd))
        }

        fn memfd_secret(this, cx, flags: u64) {
            // memfd_secret(2): an anonymous RAM-backed file whose pages the
            // kernel itself cannot address (removed from the direct map), so
            // the contents are reachable ONLY through the caller's own
            // MAP_SHARED mapping. Carrick models the guest-visible ABI: an
            // O_RDWR anonymous File description marked `secretmem`, which
            //   - rejects read(2)/write(2)-family I/O and splice with EINVAL
            //     (secretmem has no file read/write methods),
            //   - rejects MAP_PRIVATE mmap with EINVAL (mem.rs),
            //   - hides its mapped pages from `/proc/<pid>/mem` (EIO), and
            //   - supports ftruncate/fstat sizing like a memfd.
            // What carrick does NOT model: the host-kernel direct-map removal
            // itself (the pages live in ordinary guest RAM) and the implicit
            // mlock/RLIMIT_MEMLOCK accounting.
            //
            // The only accepted flag is close-on-exec, and the ABI takes the
            // O_CLOEXEC bit — NOT the FD_CLOEXEC value the man page's flag
            // name suggests. Probed differentially (`memfdsecret` probe):
            // memfd_secret(FD_CLOEXEC=1) → EINVAL; memfd_secret(O_CLOEXEC) →
            // fd with FD_CLOEXEC set.
            let _ = &cx;
            if flags & !LINUX_O_CLOEXEC != 0 {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            }
            let reservation = match this.reserve_slot_at_or_above(0) {
                Ok(res) => res,
                Err(errno) => return Ok(DispatchOutcome::errno(errno)),
            };
            let path = "/secretmem".to_string();
            // No sealing support: seals stay None (F_GET_SEALS/F_ADD_SEALS →
            // EINVAL), unlike memfd_create.
            let common = Arc::new(crate::kernel::DescriptionCommon::new(LINUX_O_RDWR));
            common.set_secretmem(true);
            let inode = carrick_vfs::InodeIdentity::new(
                0,
                super::inode_for_path(std::path::Path::new(&path)),
            );
            let description = OpenDescription::File {
                metadata: RootFsMetadata {
                    path: Path::new(&path).to_path_buf(),
                    kind: RootFsEntryKind::File,
                    mode: 0o777,
                    size: 0,
                },
                path,
                contents: FileContents::dense(Vec::new()),
                offset: 0,
                base: OpenDescriptionBase::new(0)
                    .with_fs_identity(carrick_vfs::FsIdentity::SecretMem)
                    .with_inode(inode),
                writable: true,
            };
            let fd_flags = if flags & LINUX_O_CLOEXEC != 0 {
                LINUX_FD_CLOEXEC
            } else {
                0
            };
            let open_file = crate::dispatch::fd_table::OpenFile::from_open_description_with_common(
                Arc::new(RwLock::new(description)),
                common,
                fd_flags,
            );
            let fd = match this.install_reserved_fd(reservation, open_file) {
                Ok(fd) => fd,
                Err(e) => return Ok(DispatchOutcome::errno(e)),
            };
            Ok(DispatchOutcome::returned_i32(fd))
        }
    }
}

fn linux_tid_from_u32(raw: u32) -> Option<crate::kernel::LinuxTid> {
    let signed = i32::try_from(raw).ok()?;
    let nonzero = std::num::NonZeroI32::new(signed)?;
    Some(crate::kernel::LinuxTid::from_registry_allocation(nonzero))
}

fn task_id_from_u32(raw: u32) -> Option<crate::kernel::TaskId> {
    let signed = i32::try_from(raw).ok()?;
    if signed <= 0 {
        return None;
    }
    let nonzero = std::num::NonZeroI32::new(signed)?;
    Some(crate::kernel::TaskId::from_registry_allocation(nonzero))
}

#[derive(::core::clone::Clone, ::core::marker::Copy, ::core::fmt::Debug)]
struct ResolvedCallerCreds {
    ptrace: carrick_abi::PtraceCallerCreds,
    euid: carrick_abi::NsUid,
    suid: carrick_abi::NsUid,
    egid: carrick_abi::NsGid,
    sgid: carrick_abi::NsGid,
    has_cap_dac_override: bool,
    has_cap_dac_read_search: bool,
}

fn resolved_caller_of_kernel(
    task: &crate::kernel::Task,
    creds: &crate::kernel::Credentials,
) -> ResolvedCallerCreds {
    let caps = task.caps();
    ResolvedCallerCreds {
        ptrace: task.ptrace_caller_creds(creds),
        euid: creds.euid(),
        suid: creds.suid(),
        egid: creds.egid(),
        sgid: creds.sgid(),
        has_cap_dac_override: caps.has_effective(crate::namespace::process::CAP_DAC_OVERRIDE),
        has_cap_dac_read_search: caps.has_effective(crate::namespace::process::CAP_DAC_READ_SEARCH),
    }
}

fn resolved_caller_of_zone(creds: carrick_sched_core::ZoneCredentials) -> ResolvedCallerCreds {
    ResolvedCallerCreds {
        ptrace: carrick_abi::PtraceCallerCreds {
            ruid: carrick_abi::NsUid::new(creds.ruid),
            rgid: carrick_abi::NsGid::new(creds.rgid),
            fsuid: carrick_abi::NsUid::new(creds.fsuid),
            fsgid: carrick_abi::NsGid::new(creds.fsgid),
            has_cap_sys_ptrace: creds.cap_flags & carrick_sched_core::ZONE_CRED_CAP_SYS_PTRACE != 0,
        },
        euid: carrick_abi::NsUid::new(creds.euid),
        suid: carrick_abi::NsUid::new(creds.suid),
        egid: carrick_abi::NsGid::new(creds.egid),
        sgid: carrick_abi::NsGid::new(creds.sgid),
        has_cap_dac_override: creds.cap_flags & carrick_sched_core::ZONE_CRED_CAP_DAC_OVERRIDE != 0,
        has_cap_dac_read_search: creds.cap_flags
            & carrick_sched_core::ZONE_CRED_CAP_DAC_READ_SEARCH
            != 0,
    }
}

fn ptrace_target_of_zone(
    creds: carrick_sched_core::ZoneCredentials,
) -> carrick_abi::PtraceTargetCreds {
    carrick_abi::PtraceTargetCreds {
        ruid: carrick_abi::NsUid::new(creds.ruid),
        euid: carrick_abi::NsUid::new(creds.euid),
        suid: carrick_abi::NsUid::new(creds.suid),
        rgid: carrick_abi::NsGid::new(creds.rgid),
        egid: carrick_abi::NsGid::new(creds.egid),
        sgid: carrick_abi::NsGid::new(creds.sgid),
        dumpable: carrick_abi::PtraceDumpable::from_raw(creds.dumpable),
    }
}

fn find_registry_thread_in_container(
    kernel: &crate::kernel::Kernel,
    container: Option<carrick_hal::ContainerId>,
    tid: u32,
    expected_serial: Option<u64>,
) -> Option<(crate::kernel::TaskRef, crate::kernel::ThreadRef)> {
    let container = container?;
    let linux_tid = linux_tid_from_u32(tid)?;
    let registry = kernel.registry();
    for process in registry.live_processes_for_container(container) {
        let Some(task) = registry.task(process.key.id) else {
            continue;
        };
        if let Some(thread) = task.thread(linux_tid)
            && expected_serial.is_none_or(|serial| thread.key().serial.raw() == serial)
        {
            return Some((task, thread));
        }
    }
    None
}

fn find_registry_thread_by_key(
    kernel: &crate::kernel::Kernel,
    key: crate::kernel::ThreadKey,
) -> Option<(crate::kernel::TaskRef, crate::kernel::ThreadRef)> {
    let registry = kernel.registry();
    for process in registry.live_processes() {
        let Some(task) = registry.task(process.key.id) else {
            continue;
        };
        if let Some(thread) = task.thread(key.tid)
            && thread.key().serial == key.serial
        {
            return Some((task, thread));
        }
    }
    None
}

pub(in crate::dispatch) fn resolve_native_proc_syscall_stat(
    kernel: &crate::kernel::Kernel,
    owner: Option<&crate::el1_ipc::HostIpc>,
    waiter: Option<carrick_el1_abi::RecordRef>,
    target: crate::vfs::proc::ProcSyscallTarget,
) -> Option<(carrick_abi::NsUid, carrick_abi::NsGid)> {
    let entry = resolve_native_proc_thread_request(
        kernel,
        owner,
        waiter,
        None,
        crate::vfs::proc::NativeProcThreadRequest::Syscall(target),
    )
    .target_syscall?;
    entry
        .credentials
        .map(carrick_abi::PtraceTargetCreds::proc_inode_owner)
}

pub(super) fn resolve_task_proc_syscall_stat(
    context: &crate::kernel::KernelContext,
    hvpatch_process: Option<&dyn crate::kernel::CarrierProcess>,
    target: crate::vfs::proc::ProcSyscallTarget,
) -> Option<(carrick_abi::NsUid, carrick_abi::NsGid)> {
    let entry = if let Some(entry) = resolve_task_proc_syscall(context, hvpatch_process, target) {
        Some(entry)
    } else {
        let zone_owner = context.kernel().existing_ipc();
        let zone_waiter = context.thread().control_slot().zone_record();
        let zone_authoritative = carrick_el1_abi::zone_tables().is_some()
            || zone_owner
                .as_ref()
                .and_then(|owner| owner.carrier_zone())
                .is_some()
            || context.kernel().carrier_zone().is_some();
        if !zone_authoritative {
            None
        } else {
            let visible_pid = crate::namespace::pid::ns_visible_task_pid(context.task())?;
            let internal_pid = u32::try_from(context.task().key().id.raw()).ok()?;
            let namespace = context
                .task()
                .pid_ns_region()
                .and_then(|region| region.visible_domain())
                .unwrap_or_else(carrick_el1_abi::VisibleNamespace::unmapped);
            resolve_native_proc_thread_request(
                context.kernel(),
                zone_owner.as_deref(),
                zone_waiter,
                Some(HostCallerZone {
                    namespace,
                    container: context.container().id(),
                    visible_pid,
                    internal_pid,
                    mm: context.shared().mm().id().raw(),
                }),
                crate::vfs::proc::NativeProcThreadRequest::Syscall(target),
            )
            .target_syscall
        }
    }?;
    entry
        .credentials
        .map(carrick_abi::PtraceTargetCreds::proc_inode_owner)
}

fn resolve_task_proc_syscall(
    context: &crate::kernel::KernelContext,
    hvpatch_process: Option<&dyn crate::kernel::CarrierProcess>,
    target: crate::vfs::proc::ProcSyscallTarget,
) -> Option<carrick_vfs::TargetProcSyscall> {
    use crate::vfs::proc::ProcSyscallTarget;

    let kernel = context.kernel();
    let registry = hvpatch_process
        .map(|process| process.kernel_graph().registry())
        .unwrap_or_else(|| kernel.registry());
    let container = context.container().id();

    let (task, thread): (crate::kernel::TaskRef, crate::kernel::ThreadRef) = match target {
        ProcSyscallTarget::SelfLeader => {
            let task = std::sync::Arc::clone(context.task());
            let leader = crate::kernel::LinuxTid::for_task_leader(task.key().id);
            let thread = task
                .thread(leader)
                .unwrap_or_else(|| std::sync::Arc::clone(context.thread()));
            (task, thread)
        }
        ProcSyscallTarget::ThreadSelf => (
            std::sync::Arc::clone(context.task()),
            std::sync::Arc::clone(context.thread()),
        ),
        ProcSyscallTarget::SelfTask(visible_tid) => {
            let internal_tid = crate::namespace::pid::ns_to_kernel_for(context, visible_tid)?;
            let linux_tid = linux_tid_from_u32(internal_tid)?;
            let task = std::sync::Arc::clone(context.task());
            let thread = task.thread(linux_tid)?;
            (task, thread)
        }
        ProcSyscallTarget::Process(visible_pid) => {
            let internal_pid = crate::namespace::pid::ns_to_kernel_for(context, visible_pid)?;
            let linux_tid = linux_tid_from_u32(internal_pid)?;
            if let Some(thread) = context.task().thread(linux_tid) {
                (std::sync::Arc::clone(context.task()), thread)
            } else if let Some(live) = task_id_from_u32(internal_pid)
                .and_then(|id| registry.live_process(id))
                .filter(|live| live.container == container)
            {
                let task = registry.task(live.key.id)?;
                let leader = crate::kernel::LinuxTid::for_task_leader(live.key.id);
                let thread = task.thread(leader)?;
                (task, thread)
            } else {
                let mut found = None;
                for live in registry.live_processes_for_container(container) {
                    if let Some(task) = registry.task(live.key.id)
                        && let Some(thread) = task.thread(linux_tid)
                    {
                        found = Some((task, thread));
                        break;
                    }
                }
                found?
            }
        }
        ProcSyscallTarget::ProcessTask {
            pid: visible_pid,
            tid: visible_tid,
        } => {
            let internal_pid = crate::namespace::pid::ns_to_kernel_for(context, visible_pid)?;
            let internal_tid = crate::namespace::pid::ns_to_kernel_for(context, visible_tid)?;
            let linux_tid = linux_tid_from_u32(internal_tid)?;
            let task = if u32::try_from(context.task().key().id.raw()).ok() == Some(internal_pid) {
                std::sync::Arc::clone(context.task())
            } else {
                let live = task_id_from_u32(internal_pid)
                    .and_then(|id| registry.live_process(id))
                    .filter(|live| live.container == container)?;
                registry.task(live.key.id)?
            };
            let thread = task.thread(linux_tid)?;
            (task, thread)
        }
    };
    let syscall = thread.proc_syscall(kernel, &task)?;
    let credentials = task.ptrace_target_creds(&thread.scheduling_credentials());
    Some(carrick_vfs::TargetProcSyscall {
        syscall,
        credentials: Some(credentials),
        same_thread_group: task.key() == context.task().key(),
    })
}

/// Authenticated caller namespace and container scope for zone `/proc`
/// lookups. Never falls back to another container or identity translation.
struct CallerScope {
    namespace: carrick_el1_abi::VisibleNamespace,
    container: Option<carrick_hal::ContainerId>,
    pid_ns: Option<Arc<crate::namespace::pid::NsSharedRegion>>,
    caller_group: Option<std::num::NonZeroU32>,
    caller_mm: Option<u64>,
    caller_creds: Option<ResolvedCallerCreds>,
}

fn resolve_caller_scope(
    kernel: &crate::kernel::Kernel,
    owner: Option<&crate::el1_ipc::HostIpc>,
    waiter: Option<carrick_el1_abi::RecordRef>,
    host_caller: Option<HostCallerZone>,
) -> Option<CallerScope> {
    if let Some(caller) = host_caller {
        let pid_ns = kernel
            .container(caller.container)
            .and_then(|container| container.pid_region());
        let caller_creds = waiter
            .and_then(|record| {
                crate::el1_zone::record_visible_match(kernel, owner, record, Some(caller.namespace))
            })
            .and_then(|me| me.credentials.map(resolved_caller_of_zone));
        return Some(CallerScope {
            namespace: caller.namespace,
            container: Some(caller.container),
            pid_ns,
            caller_group: std::num::NonZeroU32::new(caller.visible_pid),
            caller_mm: Some(caller.mm),
            caller_creds,
        });
    }
    let record = waiter?;
    if let Some(me) = crate::el1_zone::record_visible_match(kernel, owner, record, None) {
        let container_obj = kernel.container_for_visible_namespace(me.namespace);
        let container = container_obj.as_ref().map(|c| c.id());
        let pid_ns = container_obj.and_then(|c| c.pid_region());
        let caller_creds = me.credentials.map(resolved_caller_of_zone).or_else(|| {
            let tid = u32::try_from(me.tid).ok()?;
            find_registry_thread_in_container(kernel, container, tid, Some(me.serial)).map(
                |(task, thread)| resolved_caller_of_kernel(&task, &thread.scheduling_credentials()),
            )
        });
        return Some(CallerScope {
            namespace: me.namespace,
            container,
            pid_ns,
            caller_group: me.group,
            caller_mm: Some(me.mm),
            caller_creds,
        });
    }
    let key = crate::el1_zone::record_thread_key(kernel, owner, record)?;
    let (task, thread) = find_registry_thread_by_key(kernel, key)?;
    let pid_ns = task.pid_ns_region();
    let namespace = pid_ns
        .as_ref()
        .and_then(|region| region.visible_domain())
        .unwrap_or_else(carrick_el1_abi::VisibleNamespace::unmapped);
    let caller_group =
        crate::namespace::pid::ns_visible_task_pid(&task).and_then(std::num::NonZeroU32::new);
    Some(CallerScope {
        namespace,
        container: Some(task.container().id()),
        pid_ns,
        caller_group,
        caller_mm: Some(task.shared().mm().id().raw()),
        caller_creds: Some(resolved_caller_of_kernel(
            &task,
            &thread.scheduling_credentials(),
        )),
    })
}

struct NativeProcThreadResolution {
    process_graph: bool,
    target_syscall: Option<carrick_vfs::TargetProcSyscall>,
    target_process: Option<carrick_vfs::SyntheticProcRecord>,
    caller_creds: Option<ResolvedCallerCreds>,
}

impl NativeProcThreadResolution {
    fn absent(caller_creds: Option<ResolvedCallerCreds>) -> Self {
        Self {
            process_graph: true,
            target_syscall: None,
            target_process: None,
            caller_creds,
        }
    }
}

/// Live host-side identity of an `OpenSink::Task` caller whose zone home
/// record was released at the host boundary (`ZoneTables::release_current`).
/// Lets the shared zone resolver authenticate ring-born `CLONE_THREAD`
/// workers sharing `mm`, `namespace`, and thread-group `visible_pid` without
/// widening cross-namespace, cross-MM, or cross-process access.
struct HostCallerZone {
    namespace: carrick_el1_abi::VisibleNamespace,
    container: carrick_hal::ContainerId,
    visible_pid: u32,
    internal_pid: u32,
    mm: u64,
}

impl Copy for HostCallerZone {}

impl Clone for HostCallerZone {
    fn clone(&self) -> Self {
        *self
    }
}

fn resolve_native_proc_thread_request(
    kernel: &crate::kernel::Kernel,
    owner: Option<&crate::el1_ipc::HostIpc>,
    waiter: Option<carrick_el1_abi::RecordRef>,
    host_caller: Option<HostCallerZone>,
    request: crate::vfs::proc::NativeProcThreadRequest,
) -> NativeProcThreadResolution {
    use crate::vfs::proc::{NativeProcThreadRequest, ProcSyscallTarget};
    use carrick_abi::NativeNr;
    use carrick_guest_mem::GuestVa;
    use carrick_sched_core::ZoneSyscallObservation;
    use carrick_vfs::{
        SyntheticProcProcess, SyntheticProcRecord, SyntheticProcSyscall, TargetProcSyscall,
    };

    let Some(scope) = resolve_caller_scope(kernel, owner, waiter, host_caller) else {
        return NativeProcThreadResolution::absent(None);
    };
    let caller_ns = scope.namespace;
    let caller_creds = scope.caller_creds;
    let unmapped_container = scope.namespace == carrick_el1_abi::VisibleNamespace::unmapped()
        && scope.container.is_some();
    let to_internal = |visible: u32| match &scope.pid_ns {
        Some(region) => region.ns_to_host(visible),
        None if unmapped_container => Some(visible),
        None => None,
    };
    let to_visible = |internal: u32| match &scope.pid_ns {
        Some(region) => region.host_to_ns(internal),
        None if unmapped_container => Some(internal),
        None => None,
    };
    let zone_observation_to_syscall =
        |observed: ZoneSyscallObservation,
         internal_tid: u32,
         serial: Option<u64>,
         zone_creds: Option<carrick_sched_core::ZoneCredentials>,
         same_thread_group: bool| {
            match observed {
                ZoneSyscallObservation::Parked(regs) => {
                    let credentials = zone_creds.map(ptrace_target_of_zone).or_else(|| {
                        find_registry_thread_in_container(
                            kernel,
                            scope.container,
                            internal_tid,
                            serial,
                        )
                        .map(|(task, thread)| {
                            task.ptrace_target_creds(&thread.scheduling_credentials())
                        })
                    });
                    Some(TargetProcSyscall {
                        syscall: SyntheticProcSyscall::Blocked {
                            number: NativeNr(regs.number),
                            args: regs.args,
                            sp: GuestVa::new(regs.sp),
                            pc: GuestVa::new(regs.pc),
                        },
                        credentials,
                        same_thread_group,
                    })
                }
                ZoneSyscallObservation::Running => {
                    let credentials = zone_creds.map(ptrace_target_of_zone).or_else(|| {
                        find_registry_thread_in_container(
                            kernel,
                            scope.container,
                            internal_tid,
                            serial,
                        )
                        .map(|(task, thread)| {
                            task.ptrace_target_creds(&thread.scheduling_credentials())
                        })
                    });
                    Some(TargetProcSyscall {
                        syscall: SyntheticProcSyscall::Running,
                        credentials,
                        same_thread_group,
                    })
                }
                ZoneSyscallObservation::HostOwned { serial } => find_registry_thread_in_container(
                    kernel,
                    scope.container,
                    internal_tid,
                    Some(serial),
                )
                .and_then(|(task, thread)| {
                    Some(TargetProcSyscall {
                        syscall: thread.proc_syscall(kernel, &task)?,
                        credentials: Some(
                            task.ptrace_target_creds(&thread.scheduling_credentials()),
                        ),
                        same_thread_group,
                    })
                }),
                ZoneSyscallObservation::ParkedUnavailable => {
                    let credentials = zone_creds.map(ptrace_target_of_zone).or_else(|| {
                        find_registry_thread_in_container(
                            kernel,
                            scope.container,
                            internal_tid,
                            serial,
                        )
                        .map(|(task, thread)| {
                            task.ptrace_target_creds(&thread.scheduling_credentials())
                        })
                    });
                    Some(TargetProcSyscall {
                        syscall: SyntheticProcSyscall::NotInSyscall {
                            sp: GuestVa::new(0),
                            pc: GuestVa::new(0),
                        },
                        credentials,
                        same_thread_group,
                    })
                }
                ZoneSyscallObservation::NotFound => {
                    find_registry_thread_in_container(kernel, scope.container, internal_tid, serial)
                        .and_then(|(task, thread)| {
                            Some(TargetProcSyscall {
                                syscall: thread.proc_syscall(kernel, &task)?,
                                credentials: Some(
                                    task.ptrace_target_creds(&thread.scheduling_credentials()),
                                ),
                                same_thread_group,
                            })
                        })
                }
            }
        };

    let observe_match = |matched: carrick_sched_core::ZoneNamespaceMatch| {
        crate::el1_zone::thread_syscall_by_zone_record(
            kernel,
            owner,
            matched.reference,
            matched.tid,
            Some(matched.serial),
        )
    };

    let resolve_zone_pair = |visible_pid: u32, visible_tid: Option<u32>| {
        let proc_match = crate::el1_zone::find_record_by_visible_tid(
            kernel,
            owner,
            caller_ns,
            visible_pid,
            None,
            true,
        )?;
        let target_match = match visible_tid {
            Some(tid) => crate::el1_zone::find_record_by_visible_tid(
                kernel,
                owner,
                caller_ns,
                tid,
                Some(proc_match.mm),
                false,
            )?,
            None => proc_match,
        };
        Some((proc_match, target_match))
    };

    match request {
        NativeProcThreadRequest::Syscall(target) => {
            let same_tg_as = |matched: carrick_sched_core::ZoneNamespaceMatch| {
                scope.caller_mm == Some(matched.mm)
                    && scope.caller_group.is_some()
                    && scope.caller_group == matched.group
            };
            match target {
                ProcSyscallTarget::SelfLeader => {
                    if let Some(record) = waiter
                        && let Some(me) = crate::el1_zone::record_visible_match(
                            kernel,
                            owner,
                            record,
                            Some(caller_ns),
                        )
                    {
                        let leader = me
                            .group
                            .and_then(|tgid| {
                                crate::el1_zone::find_record_by_visible_tid(
                                    kernel,
                                    owner,
                                    caller_ns,
                                    tgid.get(),
                                    Some(me.mm),
                                    true,
                                )
                            })
                            .unwrap_or(me);
                        let observed = observe_match(leader);
                        let syscall = u32::try_from(leader.tid).ok().and_then(|tid| {
                            zone_observation_to_syscall(
                                observed,
                                tid,
                                Some(leader.serial),
                                leader.credentials,
                                true,
                            )
                        });
                        return NativeProcThreadResolution {
                            process_graph: true,
                            target_syscall: syscall,
                            target_process: None,
                            caller_creds,
                        };
                    }
                }
                ProcSyscallTarget::ThreadSelf => {
                    if let Some(record) = waiter
                        && let Some(me) = crate::el1_zone::record_visible_match(
                            kernel,
                            owner,
                            record,
                            Some(caller_ns),
                        )
                    {
                        let observed = observe_match(me);
                        let syscall = u32::try_from(me.tid).ok().and_then(|tid| {
                            zone_observation_to_syscall(
                                observed,
                                tid,
                                Some(me.serial),
                                me.credentials,
                                true,
                            )
                        });
                        return NativeProcThreadResolution {
                            process_graph: true,
                            target_syscall: syscall,
                            target_process: None,
                            caller_creds,
                        };
                    }
                }
                ProcSyscallTarget::SelfTask(visible_tid) => {
                    let caller_group_scope = waiter
                        .and_then(|record| {
                            crate::el1_zone::record_visible_match(
                                kernel,
                                owner,
                                record,
                                Some(caller_ns),
                            )
                        })
                        .and_then(|me| Some((me.mm, me.group?)))
                        .or_else(|| {
                            host_caller.and_then(|caller| {
                                std::num::NonZeroU32::new(caller.visible_pid)
                                    .map(|group| (caller.mm, group))
                            })
                        });
                    if let Some((mm, required_group)) = caller_group_scope {
                        let Some(target_match) = crate::el1_zone::find_record_by_visible_tid(
                            kernel,
                            owner,
                            caller_ns,
                            visible_tid,
                            Some(mm),
                            false,
                        )
                        .filter(|matched| matched.group == Some(required_group)) else {
                            return NativeProcThreadResolution::absent(caller_creds);
                        };
                        let observed = observe_match(target_match);
                        let syscall = u32::try_from(target_match.tid).ok().and_then(|tid| {
                            zone_observation_to_syscall(
                                observed,
                                tid,
                                Some(target_match.serial),
                                target_match.credentials,
                                true,
                            )
                        });
                        return NativeProcThreadResolution {
                            process_graph: true,
                            target_syscall: syscall,
                            target_process: None,
                            caller_creds,
                        };
                    }
                }
                ProcSyscallTarget::Process(visible_pid) => {
                    if let Some((_proc_match, target_match)) = resolve_zone_pair(visible_pid, None)
                    {
                        let observed = observe_match(target_match);
                        let syscall = u32::try_from(target_match.tid).ok().and_then(|tid| {
                            zone_observation_to_syscall(
                                observed,
                                tid,
                                Some(target_match.serial),
                                target_match.credentials,
                                same_tg_as(target_match),
                            )
                        });
                        return NativeProcThreadResolution {
                            process_graph: true,
                            target_syscall: syscall,
                            target_process: None,
                            caller_creds,
                        };
                    }
                }
                ProcSyscallTarget::ProcessTask {
                    pid: visible_pid,
                    tid: visible_tid,
                } => {
                    let proc_scope = crate::el1_zone::find_record_by_visible_tid(
                        kernel,
                        owner,
                        caller_ns,
                        visible_pid,
                        None,
                        true,
                    )
                    .and_then(|proc_match| Some((proc_match.mm, proc_match.group?)))
                    .or_else(|| {
                        host_caller
                            .filter(|caller| caller.visible_pid == visible_pid)
                            .and_then(|caller| {
                                std::num::NonZeroU32::new(caller.visible_pid)
                                    .map(|group| (caller.mm, group))
                            })
                    });
                    if let Some((mm, required_group)) = proc_scope {
                        let Some(target_match) = crate::el1_zone::find_record_by_visible_tid(
                            kernel,
                            owner,
                            caller_ns,
                            visible_tid,
                            Some(mm),
                            false,
                        )
                        .filter(|matched| matched.group == Some(required_group)) else {
                            return NativeProcThreadResolution::absent(caller_creds);
                        };
                        let observed = observe_match(target_match);
                        let syscall = u32::try_from(target_match.tid).ok().and_then(|tid| {
                            zone_observation_to_syscall(
                                observed,
                                tid,
                                Some(target_match.serial),
                                target_match.credentials,
                                same_tg_as(target_match),
                            )
                        });
                        return NativeProcThreadResolution {
                            process_graph: true,
                            target_syscall: syscall,
                            target_process: None,
                            caller_creds,
                        };
                    }
                }
            }

            // Registry fallback strictly within `scope.container` (never unscoped
            // across containers or by bare tid without a serial).
            let (check_pid, target_internal_tid) = match target {
                ProcSyscallTarget::SelfLeader | ProcSyscallTarget::ThreadSelf => {
                    let Some(internal_tid) = waiter
                        .and_then(|record| crate::el1_zone::record_tid(kernel, owner, record))
                    else {
                        return NativeProcThreadResolution::absent(caller_creds);
                    };
                    (None, internal_tid)
                }
                ProcSyscallTarget::SelfTask(visible_tid) => {
                    let Some(internal_pid) = scope.caller_group.and_then(|g| to_internal(g.get()))
                    else {
                        return NativeProcThreadResolution::absent(caller_creds);
                    };
                    let Some(internal_tid) = to_internal(visible_tid) else {
                        return NativeProcThreadResolution::absent(caller_creds);
                    };
                    (Some(internal_pid), internal_tid)
                }
                ProcSyscallTarget::Process(visible_pid) => {
                    let Some(internal_pid) = to_internal(visible_pid) else {
                        return NativeProcThreadResolution::absent(caller_creds);
                    };
                    (None, internal_pid)
                }
                ProcSyscallTarget::ProcessTask {
                    pid: visible_pid,
                    tid: visible_tid,
                } => {
                    let Some(internal_pid) = to_internal(visible_pid) else {
                        return NativeProcThreadResolution::absent(caller_creds);
                    };
                    let Some(internal_tid) = to_internal(visible_tid) else {
                        return NativeProcThreadResolution::absent(caller_creds);
                    };
                    (Some(internal_pid), internal_tid)
                }
            };
            let Some((task, thread)) = find_registry_thread_in_container(
                kernel,
                scope.container,
                target_internal_tid,
                None,
            ) else {
                return NativeProcThreadResolution::absent(caller_creds);
            };
            if let Some(internal_pid) = check_pid
                && u32::try_from(task.key().id.raw()).ok() != Some(internal_pid)
            {
                return NativeProcThreadResolution::absent(caller_creds);
            }
            let serial = thread.key().serial.raw();
            let observed = crate::el1_zone::thread_syscall_by_tid(
                kernel,
                owner,
                u64::from(target_internal_tid),
                Some(serial),
            );
            let same_tg = match target {
                ProcSyscallTarget::SelfLeader
                | ProcSyscallTarget::ThreadSelf
                | ProcSyscallTarget::SelfTask(_) => true,
                ProcSyscallTarget::Process(visible_pid)
                | ProcSyscallTarget::ProcessTask {
                    pid: visible_pid, ..
                } => {
                    scope.caller_mm == Some(task.shared().mm().id().raw())
                        && scope
                            .caller_group
                            .is_some_and(|group| group.get() == visible_pid)
                }
            };
            let syscall = zone_observation_to_syscall(
                observed,
                target_internal_tid,
                Some(serial),
                None,
                same_tg,
            );
            NativeProcThreadResolution {
                process_graph: true,
                target_syscall: syscall,
                target_process: None,
                caller_creds,
            }
        }
        NativeProcThreadRequest::Stat {
            pid: visible_pid,
            tid: visible_tid,
        } => {
            let target_visible = visible_tid.unwrap_or(visible_pid);
            let proc_info = crate::el1_zone::find_record_by_visible_tid(
                kernel,
                owner,
                caller_ns,
                visible_pid,
                None,
                true,
            )
            .map(|proc_match| (proc_match.tid, proc_match.mm, Some(proc_match), None))
            .or_else(|| {
                host_caller
                    .filter(|caller| caller.visible_pid == visible_pid)
                    .and_then(|caller| {
                        std::num::NonZeroU32::new(caller.visible_pid).map(|group| {
                            (u64::from(caller.internal_pid), caller.mm, None, Some(group))
                        })
                    })
            });
            let (internal_pid, internal_tid, target_serial, observed, tids) =
                if let Some((proc_tid, proc_mm, proc_match, required_group)) = proc_info {
                    let target_match = match visible_tid {
                        Some(tid) => {
                            let Some(matched) = crate::el1_zone::find_record_by_visible_tid(
                                kernel,
                                owner,
                                caller_ns,
                                tid,
                                Some(proc_mm),
                                false,
                            )
                            .filter(|matched| {
                                required_group.is_none_or(|group| matched.group == Some(group))
                            }) else {
                                return NativeProcThreadResolution::absent(caller_creds);
                            };
                            matched
                        }
                        None => match proc_match {
                            Some(matched) => matched,
                            None => return NativeProcThreadResolution::absent(caller_creds),
                        },
                    };
                    let (Ok(internal_pid), Ok(internal_tid)) =
                        (u32::try_from(proc_tid), u32::try_from(target_match.tid))
                    else {
                        return NativeProcThreadResolution::absent(caller_creds);
                    };
                    let observed = observe_match(target_match);
                    let mut tids =
                        crate::el1_zone::mm_visible_tids(kernel, owner, caller_ns, target_match.mm);
                    if proc_match.is_none() && !tids.contains(&visible_pid) {
                        tids.push(visible_pid);
                    }
                    if !tids.contains(&target_visible) {
                        tids.push(target_visible);
                    }
                    (
                        internal_pid,
                        internal_tid,
                        Some(target_match.serial),
                        observed,
                        tids,
                    )
                } else {
                    let Some(internal_pid) = to_internal(visible_pid) else {
                        return NativeProcThreadResolution::absent(caller_creds);
                    };
                    let Some(internal_tid) = to_internal(target_visible) else {
                        return NativeProcThreadResolution::absent(caller_creds);
                    };
                    let Some((task, thread)) = find_registry_thread_in_container(
                        kernel,
                        scope.container,
                        internal_tid,
                        None,
                    ) else {
                        return NativeProcThreadResolution::absent(caller_creds);
                    };
                    if visible_tid.is_some()
                        && u32::try_from(task.key().id.raw()).ok() != Some(internal_pid)
                    {
                        return NativeProcThreadResolution::absent(caller_creds);
                    }
                    let serial = thread.key().serial.raw();
                    let observed = crate::el1_zone::thread_syscall_by_tid(
                        kernel,
                        owner,
                        u64::from(internal_tid),
                        Some(serial),
                    );
                    (
                        internal_pid,
                        internal_tid,
                        Some(serial),
                        observed,
                        vec![target_visible],
                    )
                };
            let (state, reg_pair) = match observed {
                ZoneSyscallObservation::Parked(_) | ZoneSyscallObservation::ParkedUnavailable => {
                    let pair = find_registry_thread_in_container(
                        kernel,
                        scope.container,
                        internal_tid,
                        target_serial,
                    );
                    let state = if pair
                        .as_ref()
                        .is_some_and(|(task, _)| task.is_job_control_stopped())
                    {
                        'T'
                    } else {
                        'S'
                    };
                    (state, pair)
                }
                ZoneSyscallObservation::Running => (
                    'R',
                    find_registry_thread_in_container(
                        kernel,
                        scope.container,
                        internal_tid,
                        target_serial,
                    ),
                ),
                ZoneSyscallObservation::HostOwned { serial } => {
                    let pair = find_registry_thread_in_container(
                        kernel,
                        scope.container,
                        internal_tid,
                        Some(serial),
                    );
                    let state = pair.as_ref().map_or('S', |(task, thread)| {
                        if task.is_job_control_stopped() {
                            'T'
                        } else {
                            thread.linux_run_state().unwrap_or('S')
                        }
                    });
                    (state, pair)
                }
                ZoneSyscallObservation::NotFound => {
                    let Some(pair) = find_registry_thread_in_container(
                        kernel,
                        scope.container,
                        internal_tid,
                        target_serial,
                    ) else {
                        return NativeProcThreadResolution::absent(caller_creds);
                    };
                    let state = if pair.0.is_job_control_stopped() {
                        'T'
                    } else {
                        pair.1.linux_run_state().unwrap_or('R')
                    };
                    (state, Some(pair))
                }
            };
            let (ppid, pgrp, session, comm, user_cpu_us, system_cpu_us) = {
                let owner_task = reg_pair
                    .as_ref()
                    .map(|(task, _)| std::sync::Arc::clone(task))
                    .or_else(|| {
                        let container = scope.container?;
                        task_id_from_u32(internal_pid)
                            .and_then(|id| kernel.registry().task(id))
                            .filter(|task| task.container().id() == container)
                    });
                let (user_cpu_us, system_cpu_us) =
                    reg_pair.as_ref().map_or((0, 0), |(_, thread)| {
                        (thread.cpu_us(), thread.system_cpu_us())
                    });
                match owner_task {
                    Some(task) => {
                        let container = task.container().id();
                        let task_pid_ns = task.pid_ns_region();
                        let to_task_visible = |internal: u32| match &task_pid_ns {
                            Some(region) => region.host_to_ns(internal),
                            None => to_visible(internal),
                        };
                        let identity = kernel.task_identity(task.key().id).ok();
                        let init = kernel.container_init(container);
                        let ppid = identity
                            .as_ref()
                            .and_then(|identity| identity.parent)
                            .filter(|parent| {
                                kernel
                                    .registry()
                                    .live_process(parent.id)
                                    .is_some_and(|p| p.container == container)
                            })
                            .and_then(|parent| u32::try_from(parent.id.raw()).ok())
                            .and_then(to_task_visible)
                            .unwrap_or(if Some(task.key()) == init { 0 } else { 1 });
                        let pgrp = kernel
                            .registry()
                            .process_group_to_namespace(
                                container,
                                identity
                                    .as_ref()
                                    .map_or_else(|| task.process_group(), |id| id.process_group),
                            )
                            .unwrap_or(visible_pid);
                        let session = kernel
                            .registry()
                            .session_to_namespace(
                                container,
                                identity
                                    .as_ref()
                                    .map_or_else(|| task.session(), |id| id.session),
                            )
                            .unwrap_or(visible_pid);
                        // Reuse the exact thread-name source `synthetic_proc_threads`
                        // uses; empty falls back to `context_task_comm` inside
                        // `proc_stat_line`'s caller.
                        let comm = reg_pair
                            .as_ref()
                            .and_then(|(_, thread)| {
                                carrick_thread::thread::container_thread_name(
                                    container,
                                    thread.registry_id(),
                                )
                            })
                            .map(|name| {
                                let len = name
                                    .iter()
                                    .position(|&byte| byte == 0)
                                    .unwrap_or(name.len());
                                String::from_utf8_lossy(&name[..len]).into_owned()
                            })
                            .unwrap_or_default();
                        (ppid, pgrp, session, comm, user_cpu_us, system_cpu_us)
                    }
                    None => (
                        0,
                        visible_pid,
                        visible_pid,
                        "guest".to_owned(),
                        user_cpu_us,
                        system_cpu_us,
                    ),
                }
            };
            NativeProcThreadResolution {
                process_graph: true,
                target_syscall: None,
                target_process: Some(SyntheticProcRecord::Live(SyntheticProcProcess {
                    pid: target_visible,
                    ppid,
                    pgrp,
                    session,
                    state,
                    tids,
                    comm,
                    user_cpu_us,
                    system_cpu_us,
                })),
                caller_creds,
            }
        }
    }
}
