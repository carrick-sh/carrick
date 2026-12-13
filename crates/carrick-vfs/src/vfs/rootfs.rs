//! The `/` mount: the OCI rootfs (immutable) plus a writable overlay.
//!
//! # Theory of operation
//!
//! [`RootFsVfs`] is the home of the root filesystem, and it is the one mount
//! that is *not* registered in [`crate::vfs::VfsMounts`]. It is a sibling field
//! on the dispatcher (`fs.rootfs_vfs`) and serves every path the mount table
//! declines — i.e. everything outside `/proc`, `/sys`, `/dev`, the bind mounts,
//! and the synthetic single-file mounts. It is the *fallback* of the routing
//! layer described in [`crate::vfs`].
//!
//! Structurally it is a two-layer stack, mirroring an overlayfs:
//!
//! * **`rootfs`** — the immutable lower layer: the merged OCI image
//!   ([`crate::rootfs::RootFs`]), read-only. Reads of unmodified image files
//!   come from here.
//! * **`overlay`** — the writable upper layer, a [`crate::fs_backend::FsBackend`]
//!   trait object. Two implementations exist: an in-memory `MemoryBackend`
//!   (`--fs memory`) and a host-disk backend (`--fs host`, where the merged
//!   rootfs is materialised onto a real cap-std scratch and the overlay *is*
//!   that scratch). A guest write to an image file copies it up into the
//!   overlay; subsequent reads see the overlay copy; whiteouts in the overlay
//!   hide lower-layer entries — standard copy-up / whiteout overlay semantics.
//!
//! ## Why the dispatcher reaches into the fields directly
//!
//! Every fs syscall (`openat`, `stat`/`statx`, `unlinkat`, `mkdirat`,
//! `renameat2`, `symlinkat`, `linkat`, `readlinkat`, `fchmodat`, `utimensat`, …)
//! touches the overlay+rootfs pair, and on the hot path the dispatcher accesses
//! `rootfs_vfs.rootfs` and `rootfs_vfs.overlay` directly (and through the
//! richer [`RootFsVfs::open_for_dispatch`], which returns the rootfs-shaped
//! [`OpenDispatchResult`] the dispatcher's `OpenDescription` variants consume —
//! including a real host fd for `--fs host` regular files so reads/writes
//! survive `libc::fork`). `RootFsVfs` *also* implements the [`Vfs`] trait, and
//! those trait methods consult exactly the same `overlay`+`rootfs` state, so
//! the two access paths are byte-identical. The direct-field access is a
//! deliberate performance and incrementality choice for the busiest mount, not
//! a correctness fork; the public fields and `open_for_dispatch` are the
//! contract the dispatcher relies on.

use crate::fs_backend::{
    BackendError, FsBackend, ImmutableHostFileOpen, MemoryBackend, OverlayEntry, OverlayEntryKind,
    RealStat, SharedFileContents,
};
use crate::rootfs::{RootFs, RootFsEntryKind, RootFsError, RootFsMetadata};
use carrick_abi::LinuxErrno;
use carrick_abi::{
    LINUX_E2BIG, LINUX_EACCES, LINUX_EEXIST, LINUX_EFBIG, LINUX_EINVAL, LINUX_EISDIR, LINUX_ELOOP,
    LINUX_ENAMETOOLONG, LINUX_ENOENT, LINUX_ENOSYS, LINUX_ENOTDIR, LINUX_ENOTEMPTY, LINUX_EROFS,
    LINUX_EXDEV, LINUX_S_IFBLK, LINUX_S_IFCHR, LINUX_S_IFMT,
};
use std::ffi::CString;
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::Arc;

use super::{
    DirEnt, EntryKind, InodeIdentity, MAX_IN_MEMORY_FILE_SIZE, Metadata, OpenContext, OpenFlags,
    Vfs, VfsError, VfsHandle, WatchFd,
};

/// The `/` mount. Owns the immutable OCI rootfs (`rootfs`) and the
/// writable overlay (`overlay`). Direct field access by the
/// dispatcher is intentional for step 4 of the migration — the
/// dispatcher's existing fs syscalls each touch one or both of these
/// state pieces directly, and rewriting them all at once is the
/// follow-up step.
/// The host descriptor behind an open description, classified by the layer
/// it was opened on (#3963). An immutable-lower descriptor names the shared,
/// digest-keyed image-layer cache file itself, so the fd metadata setters
/// ([`RootFsVfs::fset_mode`], [`RootFsVfs::fset_owner`],
/// [`RootFsVfs::fset_times`]) accept only a [`MutableHostFd`]; a metadata
/// change through a lower description copies the path up instead
/// ([`RootFsVfs::copy_up_for_metadata`]).
#[derive(Clone, Copy, Debug)]
pub enum DescriptionHostFd<'a> {
    /// A writable-layer (upper or plain host) descriptor.
    Mutable(MutableHostFd<'a>),
    /// A descriptor of the immutable cached lower: read-only by type.
    ImmutableLower(ImmutableLowerFd<'a>),
}

impl<'a> DescriptionHostFd<'a> {
    /// Classify `fd` by the layer its opener recorded for it.
    ///
    /// # Safety
    ///
    /// `source` must be the layer the vfs opener reported for this very
    /// descriptor (`OpenDispatchResult::HostFile::source`, the
    /// [`RootFsVfs::dentry_fast_open`] tag), or `Mutable` for a descriptor
    /// no rootfs opener issued. Claiming `Mutable` for an immutable-lower
    /// descriptor would let the fd metadata setters write the shared
    /// image-layer cache file (#3963), so safe code cannot mint the
    /// writable authority:
    ///
    /// ```compile_fail,E0133
    /// fn forge(
    ///     vfs: &carrick_vfs::vfs::RootFsVfs,
    /// ) -> Option<carrick_vfs::vfs::rootfs::MutableHostFd<'static>> {
    ///     let (lower, ..) = vfs.dentry_fast_open("/etc/passwd", false).ok()?;
    ///     let lower: &'static std::os::fd::OwnedFd = Box::leak(Box::new(lower));
    ///     match carrick_vfs::vfs::rootfs::DescriptionHostFd::classify(
    ///         std::os::fd::AsFd::as_fd(lower),
    ///         carrick_guest_mem::PrivateFileSource::Mutable,
    ///     ) {
    ///         carrick_vfs::vfs::rootfs::DescriptionHostFd::Mutable(fd) => Some(fd),
    ///         _ => None,
    ///     }
    /// }
    /// ```
    pub unsafe fn classify(
        fd: std::os::fd::BorrowedFd<'a>,
        source: carrick_guest_mem::PrivateFileSource,
    ) -> Self {
        match source {
            carrick_guest_mem::PrivateFileSource::Mutable => Self::Mutable(MutableHostFd(fd)),
            carrick_guest_mem::PrivateFileSource::ImmutableLower => {
                Self::ImmutableLower(ImmutableLowerFd(fd))
            }
        }
    }
}

/// A writable-layer host descriptor: the only kind the fd metadata setters
/// accept. Minted only by [`DescriptionHostFd::classify`] (or, in tests, by
/// the crate itself).
#[derive(Clone, Copy, Debug)]
pub struct MutableHostFd<'a>(std::os::fd::BorrowedFd<'a>);

impl MutableHostFd<'_> {
    /// The raw host descriptor.
    pub fn raw(&self) -> std::os::fd::RawFd {
        std::os::fd::AsRawFd::as_raw_fd(&self.0)
    }
}

/// A descriptor of the immutable cached lower. It has no path to the fd
/// metadata setters:
///
/// ```compile_fail,E0308
/// fn chmod_lower(
///     vfs: &carrick_vfs::vfs::RootFsVfs,
///     lower: carrick_vfs::vfs::rootfs::ImmutableLowerFd<'_>,
/// ) {
///     vfs.fset_mode(lower, 0o600);
/// }
/// ```
///
/// ```compile_fail,E0308
/// fn chown_lower(
///     vfs: &carrick_vfs::vfs::RootFsVfs,
///     lower: carrick_vfs::vfs::rootfs::ImmutableLowerFd<'_>,
/// ) {
///     vfs.fset_owner(lower, None, None);
/// }
/// ```
///
/// ```compile_fail,E0308
/// fn touch_lower(
///     vfs: &carrick_vfs::vfs::RootFsVfs,
///     lower: carrick_vfs::vfs::rootfs::ImmutableLowerFd<'_>,
/// ) {
///     let _ = vfs.fset_times(lower, None, None);
/// }
/// ```
///
/// Nor can it be minted as a writable one outside this module:
///
/// ```compile_fail,E0423
/// fn forge(fd: std::os::fd::BorrowedFd<'_>) -> carrick_vfs::vfs::rootfs::MutableHostFd<'_> {
///     carrick_vfs::vfs::rootfs::MutableHostFd(fd)
/// }
/// ```
#[derive(Clone, Copy, Debug)]
pub struct ImmutableLowerFd<'a>(std::os::fd::BorrowedFd<'a>);

impl ImmutableLowerFd<'_> {
    /// The raw host descriptor, for reads (fstat, pread, xattr reads) only.
    pub fn raw(&self) -> std::os::fd::RawFd {
        std::os::fd::AsRawFd::as_raw_fd(&self.0)
    }
}

pub struct RootFsVfs {
    pub rootfs: Option<RootFs>,
    pub overlay: Box<dyn FsBackend>,
    pub dentry_cache: Arc<crate::vfs::DentryCache>,
    pub(crate) namespace_mutations:
        Arc<crate::vfs::namespace_mutation::NamespaceMutationCoordinator>,
}

/// A host file created for a guest `open(O_CREAT)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CreatedHostFd {
    /// The new descriptor; ownership passes to the caller.
    pub fd: i32,
    /// Whether the backend applied the guest mode natively at creation.
    pub mode_applied: bool,
    /// Device/inode of `fd`, read once from the descriptor itself so the
    /// caller need not `fstat` it again. `None` if the host refused.
    pub inode: Option<InodeIdentity>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RenameOutcome {
    Renamed,
    SameObject,
}

/// What an admitted rename's validation decided: the same name (a no-op) or a
/// real move. Every refusal is the `Err` errno.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RenameAdmission {
    SameObject,
    Moves,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct AdmittedEntryInfo {
    pub kind: RootFsEntryKind,
    pub inode: Option<InodeIdentity>,
    pub upper_nlink: Option<u32>,
    pub in_overlay: bool,
    pub in_rootfs: bool,
}

struct CopyUpResult {
    contents: Option<Arc<[u8]>>,
}

/// Richer result from [`RootFsVfs::open_for_dispatch`]. Carries the
/// rootfs-shaped types the dispatcher's existing `OpenDescription`
/// variants consume, plus a `NotFoundCreate` variant signalling that
/// the caller should perform the O_CREAT path.
pub enum OpenDispatchResult {
    File {
        metadata: RootFsMetadata,
        contents: Vec<u8>,
        writable: bool,
    },
    RootFsBackedFile {
        metadata: RootFsMetadata,
        contents: SharedFileContents,
        /// Same inode selected by open; executable readers retain it across unlink.
        object: Option<Arc<crate::fs_backend::SharedFileObject>>,
        writable: bool,
    },
    /// A regular file backed by a REAL host fd (disk-backed overlay,
    /// i.e. `--fs host`). The dispatcher wraps this as
    /// `OpenDescription::HostFile`, so reads/writes go to the shared
    /// kernel file and survive `libc::fork`.
    HostFile {
        host_fd: i32,
        metadata: RootFsMetadata,
        writable: bool,
        /// Lower-layer guest `st_ino` pinned at open time when this upper file
        /// was copied up from the immutable lower, so `fstat` keeps the same
        /// guest inode even after `unlink` or rename-over drops the origin map
        /// entry.
        guest_ino: Option<u64>,
        /// The layer `host_fd` was opened on (#3963): `ImmutableLower` names
        /// the shared image-layer cache file itself, which the dispatcher
        /// must never hand to an fd metadata setter.
        source: carrick_guest_mem::PrivateFileSource,
    },
    /// An existing directory. The listing is NOT taken here: the dispatcher
    /// lists a directory when the guest first reads it (`getdents64`), which
    /// is when Linux lists it too, and a walk/`*at` anchor never pays for an
    /// enumeration it never asks for.
    Directory { metadata: RootFsMetadata },
    /// Returned only when `want_create` was true and the path
    /// doesn't exist. The dispatcher creates the entry in the
    /// overlay itself (it knows the right initial contents / mode).
    NotFoundCreate,
}

impl OpenDispatchResult {
    /// Re-anchor the served metadata on the GUEST-ABSOLUTE path this open
    /// resolved to.
    ///
    /// The backends speak a sandbox-RELATIVE path domain (`fs_backend::
    /// normalize` drops `Component::RootDir` so the name can be handed to a
    /// cap-std/`openat` walk), and several arms below hand a backend
    /// `RootFsMetadata` straight through. But the dispatcher turns this
    /// metadata into a guest-visible `OpenDescription`, whose `metadata.path`
    /// IS the guest path the fd was opened at: `OpenDescription::open_path`
    /// serves it to `execveat(AT_EMPTY_PATH)` (glibc `fexecve`), and `fchown`/
    /// `futimens` re-resolve it. A relative path there is silently re-resolved
    /// against the caller's cwd, so `fexecve` of an image-layer binary only
    /// worked while the cwd happened to be `/` — CPython
    /// `test_posix.test_fexecve` chdirs to the executable's directory first and
    /// got ENOENT.
    ///
    /// Converting once here, at the single boundary where a backend result
    /// becomes a guest-facing one, is what keeps the two domains from mixing;
    /// no individual arm can leak the relative form.
    fn anchor_metadata_at(&mut self, guest_path: &str) {
        let metadata = match self {
            Self::File { metadata, .. }
            | Self::RootFsBackedFile { metadata, .. }
            | Self::HostFile { metadata, .. }
            | Self::Directory { metadata, .. } => metadata,
            Self::NotFoundCreate => return,
        };
        metadata.path = std::path::Path::new(guest_path).to_path_buf();
    }
}

impl RootFsVfs {
    /// Geometry for the writable root filesystem authority. Host-backed
    /// overlays report the volume containing their open root descriptor;
    /// memory overlays retain the deterministic synthetic geometry.
    pub fn statfs(&self) -> carrick_abi::LinuxStatfs {
        self.overlay
            .statfs()
            .unwrap_or_else(|| super::FsIdentity::Overlay.statfs())
    }

    pub(crate) fn with_namespace_batch<R, E>(
        &self,
        paths: &[&str],
        topology_change: bool,
        operation: impl FnOnce(
            &crate::vfs::namespace_mutation::NamespaceMutationPermit<'_>,
        ) -> Result<R, E>,
    ) -> Result<Result<R, E>, LinuxErrno> {
        self.with_namespace_batch_precheck(paths, topology_change, |_| Ok(()), operation)
    }

    fn with_namespace_batch_precheck<R, E>(
        &self,
        paths: &[&str],
        topology_change: bool,
        check_first: impl FnOnce(&ResolvedParent) -> Result<(), LinuxErrno>,
        operation: impl FnOnce(
            &crate::vfs::namespace_mutation::NamespaceMutationPermit<'_>,
        ) -> Result<R, E>,
    ) -> Result<Result<R, E>, LinuxErrno> {
        let _archive = self
            .overlay
            .archive_mutation_gate()
            .map(crate::fs_backend::ArchiveMutationGate::mutation);
        let resolve_parents = || {
            let mut check_first = Some(check_first);
            let mut parents: Vec<crate::vfs::namespace_mutation::AnchoredParent> =
                Vec::with_capacity(paths.len());
            let mut resolved_parents: std::collections::HashMap<
                &str,
                (
                    Option<Arc<OwnedFd>>,
                    crate::vfs::namespace_mutation::NamespaceParentIdentity,
                ),
            > = std::collections::HashMap::new();
            for path in paths {
                let path_obj = std::path::Path::new(path);
                let parent = path_obj
                    .parent()
                    .and_then(std::path::Path::to_str)
                    .filter(|parent| !parent.is_empty())
                    .unwrap_or("/");
                if let Some((fd, identity)) = resolved_parents.get(parent) {
                    let leaf = guest_leaf(path_obj)?;
                    parents.push(crate::vfs::namespace_mutation::AnchoredParent {
                        path: (*path).to_owned(),
                        identity: identity.clone(),
                        resolved: ResolvedParent {
                            parent_fd: fd.clone(),
                            leaf: CString::new(leaf).map_err(|_| LINUX_EINVAL)?,
                            rel: crate::fs_backend::NormalizedRelPath::from_normalized_str(path),
                        },
                    });
                    continue;
                }
                crate::probes::fs_op("path-role", "coordinator-admission", 0);
                let resolved = self.resolved_parent(path)?;
                if let Some(check) = check_first.take() {
                    check(&resolved)?;
                }
                let identity = if let Some(ref fd) = resolved.parent_fd {
                    crate::vfs::namespace_mutation::NamespaceParentIdentity::Host(
                        self.namespace_mutations
                            .parent_fd_identity(fd, |fd| {
                                Self::host_fd_inode_identity(fd.as_raw_fd())
                            })
                            .ok_or(LINUX_ENOENT)?,
                    )
                } else {
                    crate::vfs::namespace_mutation::NamespaceParentIdentity::Logical(
                        crate::fs_backend::NormalizedRelPath::from_normalized_str(parent),
                    )
                };
                resolved_parents.insert(parent, (resolved.parent_fd.clone(), identity.clone()));
                parents.push(crate::vfs::namespace_mutation::AnchoredParent {
                    path: (*path).to_owned(),
                    identity,
                    resolved,
                });
            }
            Ok(parents)
        };
        self.namespace_mutations
            .with_parents(topology_change, resolve_parents, operation)
    }

    pub fn with_archive_namespace_transaction<R, E>(
        &self,
        operation: impl FnOnce(
            &crate::vfs::namespace_mutation::NamespaceMutationPermit<'_>,
        ) -> Result<R, E>,
    ) -> Result<R, E> {
        self.namespace_mutations.with_archive(operation)
    }

    pub(crate) fn with_paths_topology_and_entry_admission<R, E>(
        &self,
        paths: &[&str],
        operation: impl FnOnce(
            &crate::vfs::namespace_mutation::NamespaceMutationPermit<'_>,
            &[Option<AdmittedEntryInfo>],
        ) -> Result<R, E>,
    ) -> Result<Result<R, E>, LinuxErrno> {
        enum Attempt<R, E> {
            Upgrade,
            Complete(Result<R, E>),
        }
        let mut operation = Some(operation);
        let mut topology_change = false;
        loop {
            let attempt = self.with_namespace_batch(paths, topology_change, |permit| {
                let mut entry_infos = Vec::with_capacity(paths.len());
                for path in paths {
                    let info = if let Some(parent) = permit.parent(path) {
                        self.admitted_entry_info(parent, path)
                    } else {
                        None
                    };
                    entry_infos.push(info);
                }
                let changes_topology = entry_infos.iter().enumerate().any(|(i, info)| {
                    if let Some(info) = info {
                        matches!(
                            info.kind,
                            RootFsEntryKind::Directory | RootFsEntryKind::Symlink
                        )
                    } else if permit.parent(paths[i]).is_none() {
                        self.lookup_nofollow(paths[i]).is_ok_and(|metadata| {
                            matches!(metadata.kind, EntryKind::Directory | EntryKind::Symlink)
                        })
                    } else {
                        false
                    }
                });
                if changes_topology && !permit.topology_exclusive() {
                    return Ok::<_, LinuxErrno>(Attempt::Upgrade);
                }
                let operation = operation.take().ok_or(LINUX_EINVAL)?;
                Ok(Attempt::Complete(operation(permit, &entry_infos)))
            })??;
            match attempt {
                Attempt::Upgrade => topology_change = true,
                Attempt::Complete(result) => return Ok(result),
            }
        }
    }

    pub fn with_paths_topology_admission<R, E>(
        &self,
        paths: &[&str],
        operation: impl FnOnce(
            &crate::vfs::namespace_mutation::NamespaceMutationPermit<'_>,
        ) -> Result<R, E>,
    ) -> Result<Result<R, E>, LinuxErrno> {
        self.with_paths_topology_and_entry_admission(paths, |permit, _entries| operation(permit))
    }

    pub fn new() -> Self {
        Self {
            rootfs: None,
            overlay: Box::new(MemoryBackend::new()),
            dentry_cache: Arc::new(crate::vfs::DentryCache::new(
                false,
                std::sync::Arc::default(),
            )),
            namespace_mutations: Arc::default(),
        }
    }

    pub fn with_rootfs(rootfs: RootFs) -> Self {
        Self {
            rootfs: Some(rootfs),
            overlay: Box::new(MemoryBackend::new()),
            dentry_cache: Arc::new(crate::vfs::DentryCache::new(
                false,
                std::sync::Arc::default(),
            )),
            namespace_mutations: Arc::default(),
        }
    }

    /// Swap the writable overlay. Returns the previously-installed
    /// backend so the caller can decide what to do with it.
    pub fn set_overlay(&mut self, backend: Box<dyn FsBackend>) -> Box<dyn FsBackend> {
        // The backing owns its cohort. Retagging it would split other live
        // observers, and would couple a returned old backing to a new one.
        let coherence = backend.cache_coherence().cloned().unwrap_or_default();
        self.dentry_cache = Arc::new(crate::vfs::DentryCache::new(backend.is_shared(), coherence));
        std::mem::replace(&mut self.overlay, backend)
    }

    /// Read stat for `path` via the dentry cache.
    pub fn dentry_stat(&self, path: &str, follow: bool) -> Result<RealStat, LinuxErrno> {
        if !self.overlay.serves_dentry_cache() {
            return Err(LINUX_ENOSYS);
        }
        self.dentry_cache
            .stat(path, follow, &*self.overlay, self.rootfs.as_ref())
    }

    pub fn has_origin_inodes(&self) -> bool {
        self.dentry_cache.has_origin_inodes()
    }

    pub fn guest_ino_for_host(&self, dev: u64, ino: u64) -> Option<u64> {
        self.dentry_cache.guest_ino_for_host(dev, ino)
    }

    pub fn guest_ino_for_upper_ino(&self, ino: u64) -> Option<u64> {
        self.dentry_cache.guest_ino_for_upper_ino(ino)
    }

    pub fn overlay_real_stat(&self, path: &str, follow: bool) -> Option<RealStat> {
        let mut real = self.overlay.real_stat(path, follow)?;
        if let Some(guest_ino) = self.guest_ino_for_upper_ino(real.ino) {
            real.ino = guest_ino;
        }
        Some(real)
    }

    pub fn overlay_stat_cache_lookup(&self, path: &str) -> Option<RealStat> {
        let mut real = self.overlay.stat_cache_lookup(path)?;
        if let Some(guest_ino) = self.guest_ino_for_upper_ino(real.ino) {
            real.ino = guest_ino;
        }
        Some(real)
    }

    /// Resolve existence and directory kind without refreshing inode attributes.
    /// Follows the final symlink using the same namespace resolver as stat.
    pub fn dentry_is_dir(&self, path: &str) -> Result<bool, LinuxErrno> {
        if !self.overlay.serves_dentry_cache() {
            return Err(LINUX_ENOSYS);
        }
        self.dentry_cache
            .lookup_path(path, true, &*self.overlay, self.rootfs.as_ref())
            .map(|resolved| resolved.dentry.kind == RootFsEntryKind::Directory)
    }

    /// Read link target for `path` via the dentry cache.
    pub fn dentry_readlink(&self, path: &str) -> Result<String, LinuxErrno> {
        if !self.overlay.serves_dentry_cache() {
            return Err(LINUX_ENOSYS);
        }
        self.dentry_cache
            .readlink(path, &*self.overlay, self.rootfs.as_ref())
    }

    /// Fast non-creating open for a regular file via the dentry cache.
    pub fn dentry_fast_open(
        &self,
        path: &str,
        write: bool,
    ) -> Result<
        (
            std::os::fd::OwnedFd,
            RealStat,
            String,
            carrick_guest_mem::PrivateFileSource,
        ),
        LinuxErrno,
    > {
        if !self.overlay.serves_dentry_cache() {
            return Err(LINUX_ENOSYS);
        }
        self.dentry_cache
            .fast_open(path, write, &*self.overlay, self.rootfs.as_ref())
    }

    pub fn host_fd_inode_identity(raw_fd: i32) -> Option<InodeIdentity> {
        #[cfg(any(test, feature = "test-support"))]
        crate::fs_backend::host::record_test_host_parent_fstat();
        let mut st: libc::stat = unsafe { core::mem::zeroed() };
        if unsafe { libc::fstat(raw_fd, &mut st) } == 0 {
            Some(InodeIdentity::new(st.st_dev as u64, st.st_ino as u64))
        } else {
            None
        }
    }

    pub(crate) fn admitted_entry_info(
        &self,
        parent: &ResolvedParent,
        path: &str,
    ) -> Option<AdmittedEntryInfo> {
        if let Some(ref pfd) = parent.parent_fd {
            let leaf_str = parent.leaf.to_str().unwrap_or("");
            if self.overlay.has_whiteout_in_dir(pfd.as_raw_fd(), leaf_str) {
                return None;
            }
            #[cfg(any(test, feature = "test-support"))]
            crate::fs_backend::host::record_test_host_stat();
            let mut st: libc::stat = unsafe { core::mem::zeroed() };
            let rc = unsafe {
                libc::fstatat(
                    pfd.as_raw_fd(),
                    parent.leaf.as_ptr(),
                    &mut st,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            };
            if rc == 0 {
                let mode = st.st_mode as u32;
                let file_type = mode & (libc::S_IFMT as u32);
                let kind = if file_type == (libc::S_IFDIR as u32) {
                    RootFsEntryKind::Directory
                } else if file_type == (libc::S_IFLNK as u32) {
                    RootFsEntryKind::Symlink
                } else if file_type == (libc::S_IFCHR as u32) {
                    RootFsEntryKind::CharDevice
                } else if file_type == (libc::S_IFIFO as u32) {
                    RootFsEntryKind::Fifo
                } else if file_type == (libc::S_IFSOCK as u32) {
                    RootFsEntryKind::Socket
                } else {
                    RootFsEntryKind::File
                };
                let inode = Some(InodeIdentity::new(st.st_dev as u64, st.st_ino as u64));
                return Some(AdmittedEntryInfo {
                    kind,
                    inode,
                    upper_nlink: Some(st.st_nlink as u32),
                    in_overlay: true,
                    in_rootfs: false,
                });
            }
            if self
                .dentry_cache
                .lower_has_entry(path, self.rootfs.as_ref())
            {
                if let Some(md) = self
                    .rootfs
                    .as_ref()
                    .and_then(|r| r.symlink_metadata(path).ok())
                {
                    let inode = self.path_inode_identity(path);
                    return Some(AdmittedEntryInfo {
                        kind: md.kind,
                        inode,
                        upper_nlink: None,
                        in_overlay: false,
                        in_rootfs: true,
                    });
                }
            }
            return None;
        }

        match self.overlay.lookup_kind(path) {
            Some(OverlayEntryKind::Deleted) => None,
            Some(OverlayEntryKind::Dir) => Some(AdmittedEntryInfo {
                kind: RootFsEntryKind::Directory,
                inode: self.path_inode_identity(path),
                upper_nlink: None,
                in_overlay: true,
                in_rootfs: false,
            }),
            Some(OverlayEntryKind::File) => Some(AdmittedEntryInfo {
                kind: RootFsEntryKind::File,
                inode: self.path_inode_identity(path),
                upper_nlink: None,
                in_overlay: true,
                in_rootfs: false,
            }),
            None => {
                if let Some(md) = self
                    .rootfs
                    .as_ref()
                    .and_then(|r| r.symlink_metadata(path).ok())
                {
                    Some(AdmittedEntryInfo {
                        kind: md.kind,
                        inode: self.path_inode_identity(path),
                        upper_nlink: None,
                        in_overlay: false,
                        in_rootfs: true,
                    })
                } else {
                    None
                }
            }
        }
    }

    pub fn path_inode_identity(&self, path: &str) -> Option<InodeIdentity> {
        if let Ok(dentry) =
            self.dentry_cache
                .lookup_path(path, false, &*self.overlay, self.rootfs.as_ref())
        {
            Some(InodeIdentity::new(dentry.dentry.dev, dentry.dentry.ino))
        } else {
            None
        }
    }

    /// Get or fill cached inode record for an open host fd and its stat.
    pub fn get_or_fill_host_inode(
        &self,
        host_fd: i32,
        st: &libc::stat,
    ) -> crate::vfs::dentry::InodeRecord {
        let dev = st.st_dev as u64;
        let ino = st.st_ino;
        if let Some(record) = self.dentry_cache.get_inode_record(dev, ino) {
            return record;
        }

        // Cache miss: read host metadata xattrs once from host_fd.
        let mode_xattr = crate::fs_backend::fget_mode_xattr(host_fd);
        let (mode, dev_type, rdev) = match mode_xattr {
            Some(m) => {
                let type_bits = m & LINUX_S_IFMT;
                if type_bits == LINUX_S_IFCHR || type_bits == LINUX_S_IFBLK {
                    let rdev = crate::fs_backend::fget_rdev_xattr(host_fd).unwrap_or(0);
                    (m & 0o7777, type_bits, rdev)
                } else {
                    (m & 0o7777, 0, 0)
                }
            }
            None => (st.st_mode as u32 & 0o7777, 0, 0),
        };
        let (uid, gid) = crate::fs_backend::fget_owner_xattr(host_fd);
        let uid = uid.unwrap_or(carrick_abi::NsUid::ROOT);
        let gid = gid.unwrap_or(carrick_abi::NsGid::ROOT);

        let record = crate::vfs::dentry::InodeRecord {
            mode,
            uid,
            gid,
            size: st.st_size as u64,
            blocks: Some(st.st_blocks.max(0) as u64),
            atime: (st.st_atime, carrick_portable::stat_atime_nsec(st)),
            mtime: (st.st_mtime, carrick_portable::stat_mtime_nsec(st)),
            ctime: (st.st_ctime, carrick_portable::stat_ctime_nsec(st)),
            nlink: st.st_nlink as u32,
            rdev,
            dev_type,
        };
        self.dentry_cache.insert_inode_record(dev, ino, record);
        record
    }

    /// Invalidate dentry/inode cache entry for an open host fd.
    pub fn invalidate_host_fd(&self, raw_fd: i32) {
        if !self.dentry_cache.has_cached_inodes() {
            return;
        }
        if let Some(inode) = Self::host_fd_inode_identity(raw_fd) {
            self.dentry_cache.inode_changed("", Some(inode));
        }
    }

    /// [`Self::invalidate_host_fd`] for a descriptor whose identity the
    /// caller already holds, without re-reading it from the host.
    pub fn invalidate_host_inode(&self, inode: InodeIdentity) {
        if !self.dentry_cache.has_cached_inodes() {
            return;
        }
        self.dentry_cache.inode_changed("", Some(inode));
    }

    /// Notify that an inode's attributes or contents changed.
    pub fn notify_inode_changed(&self, path: &str, inode: Option<InodeIdentity>) {
        self.dentry_cache.inode_changed(path, inode);
    }

    /// Pin a cached directory to prevent eviction while an fd is open on it.
    pub fn pin_dir(&self, path: &str) {
        self.dentry_cache.pin_dir(path);
    }

    /// Unpin a cached directory when an fd opened on it is closed.
    pub fn unpin_dir(&self, path: &str) {
        self.dentry_cache.unpin_dir(path);
    }

    /// Reset dentry cache on rootfs layer mutation.
    pub fn reset_dentry_cache(&mut self) {
        let is_shared = self.dentry_cache.is_shared();
        self.dentry_cache = Arc::new(crate::vfs::DentryCache::new(
            is_shared,
            Arc::clone(&self.dentry_cache.coherence),
        ));
    }

    /// Create raw host fd in writable overlay and announce creation to dentry cache.
    pub fn create_raw_fd(
        &self,
        path: &str,
        create_mode: u32,
        want_trunc: bool,
    ) -> crate::fs_backend::HostFdOpen<CreatedHostFd> {
        match self.with_namespace_batch(&[path], false, |_permit| {
            let res = self
                .overlay
                .create_raw_fd(path, create_mode, want_trunc)
                .map(|(fd, mode_applied)| CreatedHostFd {
                    fd,
                    mode_applied,
                    inode: Self::host_fd_inode_identity(fd),
                });
            if let crate::fs_backend::HostFdOpen::Served(created) = &res {
                self.dentry_cache.entry_created(path, created.inode);
                if want_trunc {
                    self.dentry_cache.inode_changed(path, created.inode);
                }
            }
            Ok::<_, LinuxErrno>(res)
        }) {
            Ok(Ok(res)) => res,
            Ok(Err(errno)) | Err(errno) => crate::fs_backend::HostFdOpen::Refused(errno),
        }
    }

    /// Create regular file in writable overlay and announce creation to dentry cache.
    pub fn create_file(&self, path: &str) -> Result<(), BackendError> {
        self.with_namespace_batch(&[path], false, |_permit| {
            self.overlay.create_file(path)?;
            self.dentry_cache.entry_created(path, None);
            Ok(())
        })
        .map_err(BackendError::Namespace)??;
        Ok(())
    }

    /// Create FIFO in writable overlay and announce creation to dentry cache.
    pub fn create_fifo(&self, path: &str, mode: u32) -> Result<(), BackendError> {
        self.with_namespace_batch(&[path], false, |_permit| {
            self.overlay.create_fifo(path, mode)?;
            self.dentry_cache.entry_created(path, None);
            Ok(())
        })
        .map_err(BackendError::Namespace)??;
        Ok(())
    }

    /// Create socket node in writable overlay and announce creation to dentry cache.
    pub fn create_socket(&self, path: &str, mode: u32) -> Result<(), BackendError> {
        self.with_namespace_batch(&[path], false, |_permit| {
            self.overlay.create_socket(path, mode)?;
            self.dentry_cache.entry_created(path, None);
            Ok(())
        })
        .map_err(BackendError::Namespace)??;
        Ok(())
    }

    /// Create device node in writable overlay and announce creation to dentry cache.
    pub fn create_device(&self, path: &str, full_mode: u32, dev: u64) -> Result<(), BackendError> {
        self.with_namespace_batch(&[path], false, |_permit| {
            self.overlay.create_device(path, full_mode, dev)?;
            self.dentry_cache.entry_created(path, None);
            Ok(())
        })
        .map_err(BackendError::Namespace)??;
        Ok(())
    }

    /// Create hard link in writable overlay and update dentry cache.
    pub fn link(&self, from: &str, to: &str) -> Result<(), LinuxErrno> {
        self.link_with_parent_check(from, to, |_| Ok(()))
    }

    /// Resolve and reserve both names once; validate the retained target parent
    /// before physical publication. The permit spans checks, copy-up, link and
    /// cache publication, so no preflight name snapshot becomes authority.
    pub fn link_with_parent_check(
        &self,
        from: &str,
        to: &str,
        check_parent: impl FnOnce(&ResolvedParent) -> Result<(), LinuxErrno>,
    ) -> Result<(), LinuxErrno> {
        self.with_namespace_batch_precheck(
            &[from, to],
            false,
            |source| {
                // Source absence precedes validation of the target parent. This
                // precheck uses the retained source capability; the identity is
                // checked again under both parent reservations before publication.
                // A shared parent is already resolved and needs no precheck.
                if std::path::Path::new(from).parent() == std::path::Path::new(to).parent() {
                    return Ok(());
                }
                if let Some(ref fd) = source.parent_fd {
                    if self
                        .overlay
                        .has_whiteout_in_dir(fd.as_raw_fd(), source.leaf.to_str().unwrap_or(""))
                    {
                        return Err(LINUX_ENOENT);
                    }
                    #[cfg(any(test, feature = "test-support"))]
                    crate::fs_backend::host::record_test_host_stat();
                    let mut stat: libc::stat = unsafe { core::mem::zeroed() };
                    if unsafe {
                        libc::fstatat(
                            fd.as_raw_fd(),
                            source.leaf.as_ptr(),
                            &mut stat,
                            libc::AT_SYMLINK_NOFOLLOW,
                        )
                    } == 0
                    {
                        return Ok(());
                    }
                    return if self
                        .dentry_cache
                        .lower_has_entry(from, self.rootfs.as_ref())
                    {
                        Ok(())
                    } else {
                        Err(LINUX_ENOENT)
                    };
                }
                self.admitted_entry_info(source, from)
                    .map(|_| ())
                    .ok_or(LINUX_ENOENT)
            },
            |permit| {
                let src = permit.parent(from).ok_or(LINUX_ENOENT)?;
                let dst = permit.parent(to).ok_or(LINUX_ENOENT)?;
                let mut entry = self.admitted_entry_info(src, from).ok_or(LINUX_ENOENT)?;
                if self.admitted_entry_info(dst, to).is_some() {
                    return Err(LINUX_EEXIST);
                }
                check_parent(dst)?;
                if entry.kind == RootFsEntryKind::Directory {
                    return Err(carrick_abi::LINUX_EPERM);
                }
                if entry.in_rootfs && !entry.in_overlay {
                    self.copy_up_lower_entry_admitted(from, false)
                        .map_err(|err| {
                            if err == LINUX_EINVAL {
                                LINUX_EROFS
                            } else {
                                err
                            }
                        })?;
                    entry = self.admitted_entry_info(src, from).ok_or(LINUX_ENOENT)?;
                }
                let inode = entry.inode;
                match self.overlay.hard_link_at(src, dst) {
                    Ok(()) => {
                        self.dentry_cache.entry_created(to, inode);
                        self.dentry_cache.inode_changed(from, inode);
                        Ok(())
                    }
                    Err(crate::fs_backend::BackendError::Unsupported) => {
                        let contents = self
                            .overlay
                            .file_contents(from)
                            .or_else(|| self.rootfs.as_ref().and_then(|r| r.read(from).ok()))
                            .unwrap_or_default();
                        match self.overlay.set_file_contents(to, contents) {
                            Ok(()) => {
                                self.dentry_cache.entry_created(to, inode);
                                self.dentry_cache.inode_changed(from, inode);
                                Ok(())
                            }
                            Err(_) => Err(LINUX_EROFS),
                        }
                    }
                    Err(_) => Err(LINUX_EROFS),
                }
            },
        )??;
        Ok(())
    }

    /// Create symlink in writable overlay and update dentry cache.
    pub fn symlink(&self, target: &str, link: &str) -> Result<(), LinuxErrno> {
        self.with_namespace_batch(&[link], true, |_permit| {
            match self.overlay.symlink(target, link) {
                Ok(()) => {
                    self.dentry_cache.entry_created(link, None);
                    Ok(())
                }
                Err(crate::fs_backend::BackendError::Unsupported) => Err(LINUX_EROFS),
                Err(_) => Err(LINUX_EROFS),
            }
        })??;
        Ok(())
    }

    /// Truncate path-based file and update dentry cache.
    pub fn truncate_path(&self, path: &str, length: u64) -> Result<(), LinuxErrno> {
        match self.overlay.open_raw_fd(path, true, false, false) {
            crate::fs_backend::HostFdOpen::Served(host_fd) => {
                let inode = Self::host_fd_inode_identity(host_fd);
                // Through the host size door, on the object opened (#1338 A1).
                // SAFETY: `host_fd` is open until the close below.
                let borrowed = unsafe { std::os::fd::BorrowedFd::borrow_raw(host_fd) };
                let err = crate::host_size::resize(borrowed, length)
                    .map_err(crate::host_to_linux_errno)
                    .err();
                unsafe { libc::close(host_fd) };
                if let Some(err) = err {
                    Err(err)
                } else {
                    self.dentry_cache.inode_changed(path, inode);
                    Ok(())
                }
            }
            crate::fs_backend::HostFdOpen::Refused(refused) => Err(refused),
            crate::fs_backend::HostFdOpen::Unavailable => Err(LINUX_EROFS),
        }
    }

    /// Set mode on path and update dentry cache.
    pub fn set_mode(&self, path: &str, mode: u32) -> Result<(), BackendError> {
        self.copy_up_for_metadata(path)
            .map_err(BackendError::Namespace)?;
        let inode = self.path_inode_identity(path);
        let res = self.overlay.set_mode(path, mode);
        match &res {
            Ok(()) | Err(BackendError::Unsupported) => {
                self.dentry_cache.inode_changed(path, inode);
            }
            _ => {}
        }
        res
    }

    /// Set owner on path and update dentry cache.
    pub fn set_owner(
        &self,
        path: &str,
        uid: Option<carrick_abi::NsUid>,
        gid: Option<carrick_abi::NsGid>,
    ) -> Result<(), BackendError> {
        self.copy_up_for_metadata(path)
            .map_err(BackendError::Namespace)?;
        let inode = self.path_inode_identity(path);
        let res = self.overlay.set_owner(path, uid, gid);
        match &res {
            Ok(()) | Err(BackendError::Unsupported) => {
                self.dentry_cache.inode_changed(path, inode);
            }
            _ => {}
        }
        res
    }

    /// Set mode on an open host file descriptor and update dentry cache.
    /// Strict (#3963): the host's refusal, as a Linux errno, never a
    /// success with the mode lost.
    pub fn fset_mode(&self, fd: MutableHostFd<'_>, mode: u32) -> Result<(), LinuxErrno> {
        let raw_fd = fd.raw();
        let result = crate::fs_backend::fset_mode(Some(&self.dentry_cache.coherence), raw_fd, mode)
            .map_err(crate::host_to_linux_errno);
        self.overlay.note_meta_xattr_written();
        self.invalidate_host_fd(raw_fd);
        result
    }

    /// The guest-visible permission bits (`mode & 0o7777`) of an open
    /// writable-layer host descriptor and whether it is a regular file, as
    /// `fstat` reports them: the guest-mode xattr, else the host mode.
    pub fn fget_mode(&self, fd: MutableHostFd<'_>) -> Result<(u32, bool), LinuxErrno> {
        let raw_fd = fd.raw();
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `fd` is a live borrowed host descriptor; `st` a valid
        // out-param.
        if unsafe { libc::fstat(raw_fd, &mut st) } != 0 {
            return Err(crate::host_to_linux_errno(carrick_portable::errno()));
        }
        let regular = st.st_mode as u32 & libc::S_IFMT as u32 == libc::S_IFREG as u32;
        let mode = crate::fs_backend::fget_mode_xattr(raw_fd).unwrap_or(st.st_mode as u32);
        Ok((mode & 0o7777, regular))
    }

    /// The guest-visible (uid, gid) of an open host fd, as fstat reports
    /// it: its owner xattrs, root for either one unset.
    pub fn fget_owner(
        &self,
        raw_fd: std::os::fd::RawFd,
    ) -> (carrick_abi::NsUid, carrick_abi::NsGid) {
        let (uid, gid) = crate::fs_backend::fget_owner_xattr(raw_fd);
        (
            uid.unwrap_or(carrick_abi::NsUid::ROOT),
            gid.unwrap_or(carrick_abi::NsGid::ROOT),
        )
    }

    /// Set owner on an open host file descriptor and update dentry cache.
    /// Strict (#3963): the host's refusal of either owner xattr, as a
    /// Linux errno, never a success with the owner lost.
    pub fn fset_owner(
        &self,
        fd: MutableHostFd<'_>,
        uid: Option<carrick_abi::NsUid>,
        gid: Option<carrick_abi::NsGid>,
    ) -> Result<(), LinuxErrno> {
        let raw_fd = fd.raw();
        let result = crate::fs_backend::try_fset_owner_xattr(
            Some(&self.dentry_cache.coherence),
            raw_fd,
            uid,
            gid,
        )
        .map_err(crate::host_to_linux_errno);
        self.overlay.note_meta_xattr_written();
        self.invalidate_host_fd(raw_fd);
        result
    }

    /// `futimens(2)` on an open writable-layer host descriptor (`None` is
    /// `UTIME_OMIT`). Returns the host errno, as a Linux errno, on failure.
    pub fn fset_times(
        &self,
        fd: MutableHostFd<'_>,
        atime: Option<(i64, i64)>,
        mtime: Option<(i64, i64)>,
    ) -> Result<(), LinuxErrno> {
        let to_ts = |t: Option<(i64, i64)>| match t {
            Some((sec, nsec)) => libc::timespec {
                tv_sec: sec as libc::time_t,
                tv_nsec: nsec as libc::c_long,
            },
            None => libc::timespec {
                tv_sec: 0,
                tv_nsec: libc::UTIME_OMIT,
            },
        };
        let times = [to_ts(atime), to_ts(mtime)];
        // SAFETY: `fd` is a live borrowed host descriptor and `times` is a
        // two-element timespec array.
        if unsafe { libc::futimens(fd.raw(), times.as_ptr()) } < 0 {
            return Err(crate::host_to_linux_errno(carrick_portable::errno()));
        }
        Ok(())
    }

    /// Copy `path` up from the immutable cached lower before a metadata
    /// change (mode, owner, times, xattrs) lands on it (#3963), through the
    /// shared #3615 staging (`copy_up_lower_entry`). The lower is the
    /// shared image-layer cache: a metadata write must never reach it.
    ///
    /// A no-op when the writable layer already holds `path` (or a whiteout
    /// for it), when the root has no immutable host lower, or when `path`
    /// names a lower DIRECTORY (directories are not copied up; their
    /// metadata keeps today's behaviour) or nothing at all (the setter then
    /// reports its own errno).
    pub fn copy_up_for_metadata(&self, path: &str) -> Result<(), LinuxErrno> {
        // A root without a lower pays nothing; a writable-layer entry needs
        // no copy.
        let Some(rootfs) = self.rootfs.as_ref() else {
            return Ok(());
        };
        if self.overlay.lookup_kind(path).is_some() {
            return Ok(());
        }
        let Some(lower) = rootfs.immutable_real_stat(path, false) else {
            return Ok(());
        };
        if matches!(lower.kind, RootFsEntryKind::Directory) {
            return Ok(());
        }
        self.copy_up_lower_entry(path).map(|_| ())
    }

    /// Set times on path and update dentry cache.
    pub fn set_times(
        &self,
        path: &str,
        atime: Option<(i64, i64)>,
        mtime: Option<(i64, i64)>,
        nofollow: bool,
    ) -> Result<(), BackendError> {
        self.copy_up_for_metadata(path)
            .map_err(BackendError::Namespace)?;
        let inode = self.path_inode_identity(path);
        let res = self.overlay.set_times(path, atime, mtime, nofollow);
        match &res {
            Ok(()) | Err(BackendError::Unsupported) => {
                self.dentry_cache.inode_changed(path, inode);
            }
            _ => {}
        }
        res
    }

    /// Open a metadata file descriptor for `path` via the dentry cache across layers.
    pub fn open_metadata_fd(
        &self,
        path: &str,
        follow: bool,
    ) -> Result<std::sync::Arc<std::os::fd::OwnedFd>, LinuxErrno> {
        if !self.overlay.serves_dentry_cache() {
            return Err(LINUX_ENOSYS);
        }
        self.dentry_cache
            .open_metadata_fd(path, follow, &*self.overlay, self.rootfs.as_ref())
    }

    /// Read xattr for `path` via the dentry cache across layers.
    pub fn get_xattr(&self, path: &str, name: &str, follow: bool) -> Result<Vec<u8>, LinuxErrno> {
        use crate::fs_backend::{is_guest_xattr_namespace, is_internal_carrick_xattr};
        use crate::vfs::errno::HostSyscallResult as _;

        if !is_guest_xattr_namespace(name) || is_internal_carrick_xattr(name) {
            return Err(carrick_abi::LINUX_ENODATA);
        }
        let cname = match std::ffi::CString::new(name) {
            Ok(c) => c,
            Err(_) => return Err(carrick_abi::LINUX_EINVAL),
        };

        if self.overlay.serves_dentry_cache() {
            let owned_fd = match self.open_metadata_fd(path, follow) {
                Ok(fd) => fd,
                Err(LINUX_EXDEV) => return self.overlay.get_xattr(path, name, follow),
                Err(e) => return Err(e),
            };
            let host_fd = std::os::fd::AsRawFd::as_raw_fd(&*owned_fd);
            let needed = unsafe {
                carrick_portable::fgetxattr(host_fd, cname.as_ptr(), std::ptr::null_mut(), 0)
            };
            let needed = needed.host_syscall_errno()?;
            let mut buf = vec![0u8; needed as usize];
            let n = unsafe {
                carrick_portable::fgetxattr(
                    host_fd,
                    cname.as_ptr(),
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len() as libc::size_t,
                )
            };
            n.host_syscall_errno().map(|n| {
                buf.truncate(n as usize);
                buf
            })
        } else {
            self.overlay.get_xattr(path, name, follow)
        }
    }

    /// List xattrs for `path` via the dentry cache across layers.
    pub fn list_xattr(&self, path: &str, follow: bool) -> Result<Vec<String>, LinuxErrno> {
        use crate::fs_backend::{is_guest_xattr_namespace, is_internal_carrick_xattr};
        use crate::vfs::errno::HostSyscallResult as _;

        fn collect_names(
            needed: isize,
            mut read: impl FnMut(&mut [u8]) -> isize,
        ) -> Result<Vec<String>, LinuxErrno> {
            let needed = match needed.host_syscall_errno() {
                Ok(needed) => needed,
                Err(carrick_abi::LINUX_ENODATA) => return Ok(Vec::new()),
                Err(err) => return Err(err),
            };
            let mut buf = vec![0u8; needed as usize];
            let n = match read(&mut buf).host_syscall_errno() {
                Ok(n) => n,
                Err(carrick_abi::LINUX_ENODATA) => return Ok(Vec::new()),
                Err(err) => return Err(err),
            };
            buf.truncate(n as usize);
            let names = buf
                .split(|&b| b == 0)
                .filter(|s| !s.is_empty())
                .filter_map(|s| std::str::from_utf8(s).ok())
                .filter(|s| is_guest_xattr_namespace(s) && !is_internal_carrick_xattr(s))
                .map(|s| s.to_owned())
                .collect();
            Ok(names)
        }

        if self.overlay.serves_dentry_cache() {
            let owned_fd = match self.open_metadata_fd(path, follow) {
                Ok(fd) => fd,
                Err(LINUX_EXDEV) => return self.overlay.list_xattr(path, follow),
                Err(e) => return Err(e),
            };
            let host_fd = std::os::fd::AsRawFd::as_raw_fd(&*owned_fd);
            let needed = unsafe { carrick_portable::flistxattr(host_fd, std::ptr::null_mut(), 0) };
            collect_names(needed, |buf| unsafe {
                carrick_portable::flistxattr(
                    host_fd,
                    buf.as_mut_ptr() as *mut libc::c_char,
                    buf.len() as libc::size_t,
                )
            })
        } else {
            self.overlay.list_xattr(path, follow)
        }
    }

    /// Remove xattr on path via overlay or dentry cache fallback.
    pub fn remove_xattr(&self, path: &str, name: &str, follow: bool) -> Result<(), LinuxErrno> {
        use crate::fs_backend::{is_guest_xattr_namespace, is_internal_carrick_xattr};
        use crate::vfs::errno::HostSyscallResult as _;

        if !is_guest_xattr_namespace(name) || is_internal_carrick_xattr(name) {
            return Err(carrick_abi::LINUX_ENODATA);
        }
        self.copy_up_for_metadata(path)?;
        let inode = self.path_inode_identity(path);
        let overlay_res = self.overlay.remove_xattr(path, name, follow);
        if overlay_res.is_ok() {
            self.dentry_cache.inode_changed(path, inode);
            return Ok(());
        }
        if self.overlay.serves_dentry_cache() && matches!(overlay_res, Err(LINUX_ENOENT)) {
            if let Ok(owned_fd) = self.open_metadata_fd(path, follow) {
                let cname = match std::ffi::CString::new(name) {
                    Ok(c) => c,
                    Err(_) => return Err(carrick_abi::LINUX_EINVAL),
                };
                let host_fd = std::os::fd::AsRawFd::as_raw_fd(&*owned_fd);
                let rc = unsafe { carrick_portable::fremovexattr(host_fd, cname.as_ptr()) };
                let res = rc.host_syscall_errno().map(|_| ());
                if res.is_ok() {
                    self.dentry_cache.inode_changed(path, inode);
                }
                return res;
            }
        }
        overlay_res
    }

    /// Set xattr on path and update dentry cache.
    pub fn set_xattr(
        &self,
        path: &str,
        name: &str,
        value: &[u8],
        flags: i32,
        follow: bool,
    ) -> Result<(), LinuxErrno> {
        self.copy_up_for_metadata(path)?;
        let inode = self.path_inode_identity(path);
        self.overlay.set_xattr(path, name, value, flags, follow)?;
        self.dentry_cache.inode_changed(path, inode);
        Ok(())
    }

    /// `fsetxattr(2)` on an open writable-layer host descriptor: the
    /// descriptor form of [`Self::set_xattr`], so a held lower file's
    /// attribute lands on its verified copy, never on the name (#3963).
    pub fn fset_xattr(
        &self,
        fd: MutableHostFd<'_>,
        name: &str,
        value: &[u8],
        flags: i32,
    ) -> Result<(), LinuxErrno> {
        use crate::fs_backend::{is_guest_xattr_namespace, is_internal_carrick_xattr};
        use crate::vfs::errno::HostSyscallResult as _;
        if !is_guest_xattr_namespace(name) || is_internal_carrick_xattr(name) {
            return Err(carrick_abi::LINUX_ENOTSUP);
        }
        let cname = std::ffi::CString::new(name).map_err(|_| carrick_abi::LINUX_EINVAL)?;
        let mut opts: libc::c_int = 0;
        let xflags = carrick_abi::LinuxXattrFlags::from_bits_truncate(flags);
        if xflags.contains(carrick_abi::LinuxXattrFlags::CREATE) {
            opts |= carrick_portable::XATTR_CREATE;
        }
        if xflags.contains(carrick_abi::LinuxXattrFlags::REPLACE) {
            opts |= carrick_portable::XATTR_REPLACE;
        }
        // SAFETY: `fd` is a live borrowed descriptor, `cname` is
        // NUL-terminated and `value` is a live buffer of its length.
        let rc = unsafe {
            carrick_portable::fsetxattr(
                fd.raw(),
                cname.as_ptr(),
                value.as_ptr() as *const libc::c_void,
                value.len() as libc::size_t,
                opts,
            )
        };
        rc.host_syscall_errno()?;
        self.invalidate_host_fd(fd.raw());
        Ok(())
    }

    /// Set file contents and update dentry cache.
    pub fn set_file_contents(&self, path: &str, contents: Vec<u8>) -> Result<(), BackendError> {
        self.with_namespace_batch(&[path], false, |_permit| {
            let inode = self.path_inode_identity(path);
            self.overlay.set_file_contents(path, contents)?;
            self.dentry_cache.entry_created(path, inode);
            self.dentry_cache.inode_changed(path, inode);
            Ok(())
        })
        .map_err(BackendError::Namespace)??;
        Ok(())
    }

    /// Write file range and update dentry cache.
    pub fn write_file_range(
        &self,
        path: &str,
        offset: usize,
        bytes: &[u8],
        final_size: usize,
    ) -> Result<(), BackendError> {
        self.with_namespace_batch(&[path], false, |_permit| {
            let inode = self.path_inode_identity(path);
            self.overlay
                .write_file_range(path, offset, bytes, final_size)?;
            self.dentry_cache.entry_created(path, inode);
            self.dentry_cache.inode_changed(path, inode);
            Ok(())
        })
        .map_err(BackendError::Namespace)??;
        Ok(())
    }

    /// Non-following metadata lookup (the `lstat`/`AT_SYMLINK_NOFOLLOW`
    /// counterpart to the symlink-following [`Vfs::lookup`]). If the final
    /// path component is a symlink, this reports the link itself
    /// (`EntryKind::Symlink`, size = byte length of the target string) rather
    /// than resolving it. Used by `statx`/`newfstatat` when the guest passes
    /// `AT_SYMLINK_NOFOLLOW` and the writable backend can't answer a
    /// `real_stat` (e.g. the in-memory backend).
    pub fn lookup_nofollow(&self, path: &str) -> Result<Metadata, VfsError> {
        if path.split('/').any(|c| c.len() > 255) {
            return Err(LINUX_ENAMETOOLONG);
        }
        if self.overlay.serves_dentry_cache() {
            match self.dentry_stat(path, false) {
                Ok(real) => {
                    let kind = match real.kind {
                        RootFsEntryKind::File => EntryKind::File,
                        RootFsEntryKind::Directory => EntryKind::Directory,
                        RootFsEntryKind::CharDevice => EntryKind::CharDevice,
                        RootFsEntryKind::Fifo => EntryKind::Fifo,
                        RootFsEntryKind::Socket => EntryKind::Socket,
                        RootFsEntryKind::Symlink => EntryKind::Symlink,
                    };
                    return Ok(Metadata {
                        kind,
                        mode: real.mode,
                        size: real.size,
                        uid: real.uid.raw() as libc::uid_t,
                        gid: real.gid.raw() as libc::gid_t,
                        mtime_secs: real.mtime.0,
                        mtime_nanos: real.mtime.1 as u32,
                    });
                }
                Err(LINUX_ENOENT) => return Err(LINUX_ENOENT),
                Err(LINUX_ENOTDIR) => return Err(LINUX_ENOTDIR),
                Err(LINUX_ELOOP) => return Err(LINUX_ELOOP),
                Err(LINUX_ENAMETOOLONG) => return Err(LINUX_ENAMETOOLONG),
                _ => {}
            }
        }
        // Ask backends that can cheaply prove "not a symlink" first. The Darwin
        // host backend answers regular files/directories from one contained fd
        // and returns None for symlinks and exceptional file types, preserving
        // the exact readlink/lstat fallback below.
        if let Some(metadata) = self.overlay.fast_nofollow_metadata(path) {
            let kind = match metadata.kind {
                RootFsEntryKind::File => EntryKind::File,
                RootFsEntryKind::Directory => EntryKind::Directory,
                RootFsEntryKind::CharDevice => EntryKind::CharDevice,
                RootFsEntryKind::Fifo => EntryKind::Fifo,
                RootFsEntryKind::Socket => EntryKind::Socket,
                RootFsEntryKind::Symlink => EntryKind::Symlink,
            };
            return Ok(Metadata {
                kind,
                mode: metadata.mode,
                size: metadata.size as u64,
                uid: 0,
                gid: 0,
                mtime_secs: 0,
                mtime_nanos: 0,
            });
        }
        let overlay_proven_absent = self.overlay.fast_nofollow_absent(path);
        if !overlay_proven_absent
            && std::path::Path::new(path)
                .ancestors()
                .filter(|ancestor| !ancestor.as_os_str().is_empty())
                .any(|ancestor| self.overlay.is_deleted(ancestor.to_string_lossy().as_ref()))
        {
            return Err(LINUX_ENOENT);
        }
        // A symlink materialised in the writable overlay.
        if !overlay_proven_absent && let Some(target) = self.overlay.read_link(path) {
            return Ok(Metadata {
                kind: EntryKind::Symlink,
                mode: 0o777,
                size: target.len() as u64,
                uid: 0,
                gid: 0,
                mtime_secs: 0,
                mtime_nanos: 0,
            });
        }
        // A symlink in the immutable rootfs layer: report the link, not its
        // target. Non-symlink entries fall through to the regular (following)
        // lookup, which is identical for them.
        if let Some(rootfs) = self.rootfs.as_ref()
            && let Ok(md) = rootfs.symlink_metadata(path)
            && (overlay_proven_absent || matches!(md.kind, RootFsEntryKind::Symlink))
        {
            let kind = match md.kind {
                RootFsEntryKind::File => EntryKind::File,
                RootFsEntryKind::Directory => EntryKind::Directory,
                RootFsEntryKind::CharDevice => EntryKind::CharDevice,
                RootFsEntryKind::Fifo => EntryKind::Fifo,
                RootFsEntryKind::Socket => EntryKind::Socket,
                RootFsEntryKind::Symlink => EntryKind::Symlink,
            };
            return Ok(Metadata {
                kind,
                mode: md.mode,
                size: md.size as u64,
                uid: 0,
                gid: 0,
                mtime_secs: 0,
                mtime_nanos: 0,
            });
        }
        if overlay_proven_absent {
            return Err(LINUX_ENOENT);
        }
        self.lookup(path)
    }

    /// Real host identity for a path the writable upper does not hold, read
    /// from the immutable cache lower.
    ///
    /// EXISTENCE is not this method's business — whiteouts, copy-up and
    /// cross-layer symlinks are the layered resolver's job, and a caller must
    /// have already established through it that `path` resolves to the lower.
    /// This only supplies the identity fields ([`crate::vfs::Metadata`] and
    /// [`crate::rootfs::RootFsMetadata`] carry neither an inode nor a link
    /// count nor a timestamp) so the path lane can report the SAME host inode
    /// the fd lane's `fstat` and `getdents64`'s `d_ino` already report.
    pub fn immutable_lower_real_stat(
        &self,
        path: &str,
        follow: bool,
    ) -> Option<crate::fs_backend::RealStat> {
        self.rootfs.as_ref()?.immutable_real_stat(path, follow)
    }

    /// Open an upper-absent immutable-lower regular file without first
    /// re-walking every intermediate component through the layered resolver.
    ///
    /// The host overlay's sparse-miss proof is authoritative only while it has
    /// no symlink or whiteout markers. The fork-shared generation sampled
    /// around both the upper proof and lower open turns any concurrent
    /// copy-up/create into a failed fast attempt; the caller then takes the
    /// exact resolving path.
    pub fn open_immutable_lower_readonly(&self, path: &str) -> ImmutableHostFileOpen {
        let generation = self.overlay.structural_generation();
        if !self.overlay.fast_nofollow_absent(path) {
            return ImmutableHostFileOpen::Fallback;
        }
        let Some(rootfs) = self.rootfs.as_ref() else {
            return ImmutableHostFileOpen::Fallback;
        };
        let result = rootfs.open_immutable_file_readonly(path);
        if self.overlay.structural_generation() != generation {
            return ImmutableHostFileOpen::Fallback;
        }
        result
    }

    /// Richer open variant the dispatcher uses for the openat
    /// fallback after VFS-mount routing (/dev /proc /sys). Returns
    /// the full rootfs-shaped metadata + entries / contents that the
    /// dispatcher's `OpenDescription::File` / `Directory` variants
    /// need, including the writable-overlay-promotion semantics for
    /// rootfs files opened with O_WRONLY/O_RDWR.
    ///
    /// The Vfs-trait `open` method returns `VfsHandle::Bytes` for
    /// reads only; this method covers the writable + directory
    /// cases that don't fit neatly into the trait surface yet.
    pub fn open_for_dispatch(
        &self,
        path: &str,
        want_create: bool,
        want_excl: bool,
        want_trunc: bool,
        writable_request: bool,
    ) -> Result<OpenDispatchResult, LinuxErrno> {
        if writable_request || want_trunc {
            return self.with_namespace_batch(&[path], false, |_permit| {
                self.open_for_dispatch_admitted(
                    path,
                    want_create,
                    want_excl,
                    want_trunc,
                    writable_request,
                )
            })?;
        }
        self.open_for_dispatch_admitted(path, want_create, want_excl, want_trunc, writable_request)
    }

    /// Copy up and truncate a still-linked immutable lower file for a verified
    /// `/proc/self/fd/N` `O_RDONLY | O_TRUNC` reopen. Runs under the path's
    /// namespace batch lock so a racing unlink or rename cannot substitute a
    /// different file before copy-up:
    /// - If `path` still resolves to `expected_host` (or was concurrently
    ///   copied up with origin `expected_guest_ino`), materialises/truncates
    ///   the upper entry and returns `Ok(Some(OpenDispatchResult))` opened
    ///   read-only.
    /// - If `path` was unlinked or replaced by a different object, performs NO
    ///   mutation and returns `Ok(None)` so the caller falls back to the held
    ///   description (`EROFS`).
    pub fn copy_up_lower_for_verified_reopen_truncate(
        &self,
        path: &str,
        expected_host: InodeIdentity,
        expected_guest_ino: u64,
    ) -> Result<Option<OpenDispatchResult>, LinuxErrno> {
        self.with_namespace_batch(&[path], false, |_permit| {
            let Some(path_host) = self.path_inode_identity(path) else {
                return Ok(None);
            };
            let origin_guest_ino = self.guest_ino_for_host(path_host.dev, path_host.ino);
            let path_guest_ino = origin_guest_ino.unwrap_or(path_host.ino);
            let still_expected_lower =
                path_host == expected_host && path_guest_ino == expected_guest_ino;
            let concurrently_copied_up = origin_guest_ino == Some(expected_guest_ino);
            if !still_expected_lower && !concurrently_copied_up {
                return Ok(None);
            }
            self.open_for_dispatch_admitted(path, false, false, true, false)
                .map(Some)
        })?
    }

    fn open_for_dispatch_admitted(
        &self,
        path: &str,
        want_create: bool,
        want_excl: bool,
        want_trunc: bool,
        writable_request: bool,
    ) -> Result<OpenDispatchResult, LinuxErrno> {
        let mut result = self.open_for_dispatch_inner(
            path,
            want_create,
            want_excl,
            want_trunc,
            writable_request,
        )?;
        // Cross from the backends' sandbox-relative path domain into the
        // guest-absolute one exactly once — see `anchor_metadata_at`.
        result.anchor_metadata_at(path);
        if (writable_request || want_trunc) && !matches!(result, OpenDispatchResult::NotFoundCreate)
        {
            self.dentry_cache
                .entry_created(path, self.path_inode_identity(path));
        }
        if want_trunc && !matches!(result, OpenDispatchResult::NotFoundCreate) {
            let inode = match &result {
                OpenDispatchResult::HostFile { host_fd, .. } => {
                    Self::host_fd_inode_identity(*host_fd)
                }
                _ => self.path_inode_identity(path),
            };
            self.dentry_cache.inode_changed(path, inode);
        }
        if let OpenDispatchResult::HostFile {
            host_fd,
            ref mut guest_ino,
            ..
        } = result
            && guest_ino.is_none()
            && self.dentry_cache.has_origin_inodes()
            && let Some(inode) = Self::host_fd_inode_identity(host_fd)
        {
            *guest_ino = self.dentry_cache.guest_ino_for_host(inode.dev, inode.ino);
        }
        Ok(result)
    }

    fn open_for_dispatch_inner(
        &self,
        path: &str,
        want_create: bool,
        want_excl: bool,
        want_trunc: bool,
        writable_request: bool,
    ) -> Result<OpenDispatchResult, LinuxErrno> {
        if !(want_create && want_excl)
            && let Some(entry) = self.overlay.shared_file_entry(path, want_trunc)
        {
            return Ok(OpenDispatchResult::RootFsBackedFile {
                metadata: entry.metadata,
                contents: entry.contents,
                object: entry.object,
                writable: writable_request,
            });
        }

        // Overlay-first: tombstone short-circuits to ENOENT for the
        // non-create case (with O_CREAT we treat it as "no file in
        // the way" and let the caller create).
        let overlay_kind = self.overlay.lookup_kind(path);
        let overlay_deleted = matches!(overlay_kind, Some(OverlayEntryKind::Deleted));
        match overlay_kind {
            Some(OverlayEntryKind::File) => {
                if want_create && want_excl {
                    return Err(LINUX_EEXIST);
                }
                if let Some((host_fd, metadata)) = self
                    .overlay
                    .open_raw_fd_with_metadata(path, writable_request, false, want_trunc)
                    .lowerable()?
                {
                    return Ok(OpenDispatchResult::HostFile {
                        host_fd,
                        metadata,
                        writable: writable_request,
                        guest_ino: None,
                        source: carrick_guest_mem::PrivateFileSource::Mutable,
                    });
                }
                let backend_md = self.overlay.metadata(path);
                let mode = backend_md.as_ref().map(|m| m.mode).unwrap_or(0o644);
                // Disk-backed overlay (--fs host): hand back a REAL host
                // fd so reads/writes share the kernel file across fork.
                if let Some(host_fd) = self
                    .overlay
                    .open_raw_fd(path, writable_request, false, want_trunc)
                    .lowerable()?
                {
                    let size = if want_trunc {
                        0
                    } else {
                        backend_md.as_ref().map(|m| m.size).unwrap_or(0)
                    };
                    let metadata = RootFsMetadata {
                        path: std::path::Path::new(path).to_path_buf(),
                        kind: RootFsEntryKind::File,
                        mode,
                        size,
                    };
                    return Ok(OpenDispatchResult::HostFile {
                        host_fd,
                        metadata,
                        writable: writable_request,
                        guest_ino: None,
                        source: carrick_guest_mem::PrivateFileSource::Mutable,
                    });
                }
                if let Some(contents) = self.overlay.shared_file_contents(path) {
                    let metadata = RootFsMetadata {
                        path: std::path::Path::new(path).to_path_buf(),
                        kind: RootFsEntryKind::File,
                        mode,
                        size: contents.len,
                    };
                    return Ok(OpenDispatchResult::RootFsBackedFile {
                        metadata,
                        contents,
                        object: None,
                        writable: writable_request,
                    });
                }
                // open_raw_fd failed. `lookup` reports a symlink as a File whose
                // "contents" are the link target (for readlink/content reads). A
                // following open(2) must NOT see that — it follows the link, so a
                // BROKEN symlink (target gone) is ENOENT, exactly like stat (and
                // not the lookup hack's target-string). Detect: this path is a
                // symlink AND following it finds no target.
                if matches!(
                    backend_md.as_ref().map(|m| m.kind),
                    Some(RootFsEntryKind::Symlink)
                ) && self.overlay.real_stat(path, true).is_none()
                {
                    return Err(LINUX_ENOENT);
                }
                // In-memory overlay (MemoryBackend): cached-bytes File.
                let mut contents = match self.overlay.lookup(path) {
                    Some(OverlayEntry::File(contents)) => contents,
                    Some(OverlayEntry::Deleted) => return Err(LINUX_ENOENT),
                    Some(OverlayEntry::Dir) => return Err(LINUX_EISDIR),
                    None => return Err(LINUX_ENOENT),
                };
                if want_trunc {
                    contents.clear();
                    self.overlay
                        .set_file_contents(path, contents.clone())
                        .map_err(|_| LINUX_EINVAL)?;
                }
                let metadata = RootFsMetadata {
                    path: std::path::Path::new(path).to_path_buf(),
                    kind: RootFsEntryKind::File,
                    mode,
                    size: contents.len(),
                };
                return Ok(OpenDispatchResult::File {
                    metadata,
                    contents,
                    writable: writable_request,
                });
            }
            Some(OverlayEntryKind::Dir) => {
                // O_EXCL "fail if it already exists" takes priority over EISDIR
                // (Linux open(2)): tempfile.mkstemp relies on EEXIST to retry the
                // next candidate name when it collides with an existing dir.
                if want_create && want_excl {
                    return Err(LINUX_EEXIST);
                }
                if writable_request {
                    return Err(LINUX_EISDIR);
                }
                let metadata = RootFsMetadata {
                    path: std::path::Path::new(path).to_path_buf(),
                    kind: RootFsEntryKind::Directory,
                    mode: 0o755,
                    size: 0,
                };
                return Ok(OpenDispatchResult::Directory { metadata });
            }
            Some(OverlayEntryKind::Deleted) => {}
            _ => {}
        }
        // Rootfs lookup. Tombstoned paths are treated as not-found
        // so O_CREAT can fall through cleanly.
        let rootfs_metadata: Option<RootFsMetadata> = if overlay_deleted {
            None
        } else if let Some(rootfs) = self.rootfs.as_ref() {
            match rootfs.metadata(path) {
                Ok(metadata) => Some(metadata),
                Err(RootFsError::NotFound(_)) => None,
                Err(e) => return Err(crate::vfs::errno::rootfs_errno(e)),
            }
        } else {
            None
        };
        match rootfs_metadata {
            Some(metadata) => match metadata.kind {
                // CharDevice/Fifo never occur in the / rootfs (only via /dev
                // mounts or the overlay, where guest FIFOs are intercepted
                // before open_for_dispatch); treat like a regular file for the
                // unreachable case.
                RootFsEntryKind::File | RootFsEntryKind::CharDevice | RootFsEntryKind::Fifo => {
                    if want_create && want_excl {
                        return Err(LINUX_EEXIST);
                    }
                    // Disk-backed overlay (--fs host): the whole rootfs is
                    // materialised on the cap-std scratch, so a writable open
                    // of a rootfs file gets a REAL host fd — writes land on
                    // disk and share across fork. Without this, writes went to
                    // an in-memory copy (invisible to forked children and
                    // never persisted), and renames of rootfs files hit EROFS
                    // (dpkg's status/status-old rewrite failed).
                    if let Some(host_fd) = self
                        .overlay
                        .open_raw_fd(path, writable_request, false, want_trunc)
                        .lowerable()?
                    {
                        let size = if want_trunc { 0 } else { metadata.size };
                        let md = RootFsMetadata {
                            path: std::path::Path::new(path).to_path_buf(),
                            kind: RootFsEntryKind::File,
                            mode: metadata.mode,
                            size,
                        };
                        return Ok(OpenDispatchResult::HostFile {
                            host_fd,
                            metadata: md,
                            writable: writable_request,
                            guest_ino: None,
                            source: carrick_guest_mem::PrivateFileSource::Mutable,
                        });
                    }
                    // INVARIANT: reaching this branch required reading metadata
                    // from self.rootfs above, so it is necessarily Some here.
                    #[allow(clippy::expect_used)]
                    let rootfs = self
                        .rootfs
                        .as_ref()
                        .expect("rootfs metadata implies rootfs");
                    if !writable_request
                        && !want_trunc
                        && let Some(host_file) = rootfs.open_file_readonly(path)
                    {
                        use std::os::fd::IntoRawFd as _;
                        return Ok(OpenDispatchResult::HostFile {
                            host_fd: host_file.into_raw_fd(),
                            metadata,
                            writable: false,
                            guest_ino: None,
                            source: carrick_guest_mem::PrivateFileSource::ImmutableLower,
                        });
                    }
                    if writable_request || want_trunc {
                        let copied = self.copy_up_lower_entry_admitted(path, want_trunc)?;
                        if let Some((host_fd, host_metadata)) = self
                            .overlay
                            .open_raw_fd_with_metadata(path, writable_request, false, false)
                            .lowerable()?
                        {
                            return Ok(OpenDispatchResult::HostFile {
                                host_fd,
                                metadata: host_metadata,
                                writable: writable_request,
                                guest_ino: None,
                                source: carrick_guest_mem::PrivateFileSource::Mutable,
                            });
                        }
                        if want_trunc {
                            let md = RootFsMetadata {
                                path: metadata.path.clone(),
                                kind: metadata.kind,
                                mode: metadata.mode,
                                size: 0,
                            };
                            return Ok(OpenDispatchResult::File {
                                metadata: md,
                                contents: Vec::new(),
                                writable: writable_request,
                            });
                        }
                        let contents = copied.contents.unwrap_or_else(|| Arc::from(&[][..]));
                        return Ok(OpenDispatchResult::RootFsBackedFile {
                            object: None,
                            metadata,
                            contents: SharedFileContents {
                                object_id: crate::fs_backend::fresh_file_object_id(),
                                len: contents.len(),
                                base: contents,
                                dirty: std::collections::BTreeMap::new(),
                            },
                            writable: writable_request,
                        });
                    }
                    let contents = rootfs.read(path).map_err(crate::vfs::errno::rootfs_errno)?;
                    Ok(OpenDispatchResult::File {
                        metadata,
                        contents,
                        writable: false,
                    })
                }
                RootFsEntryKind::Directory => {
                    // O_EXCL takes priority over EISDIR (see the overlay Dir arm).
                    if want_create && want_excl {
                        return Err(LINUX_EEXIST);
                    }
                    Ok(OpenDispatchResult::Directory { metadata })
                }
                RootFsEntryKind::Symlink => Err(LINUX_EINVAL),
                // open(2) of an AF_UNIX socket node → ENXIO on Linux (no device
                // to open). A socket node only ever lives in the writable
                // overlay (created by bind), not the immutable rootfs, so this
                // is reached only via a guest open of a bound socket path.
                RootFsEntryKind::Socket => Err(carrick_abi::LINUX_ENXIO),
            },
            None => {
                if want_create {
                    Ok(OpenDispatchResult::NotFoundCreate)
                } else {
                    Err(LINUX_ENOENT)
                }
            }
        }
    }

    pub fn watch_fds(&self, path: &str) -> Result<Vec<WatchFd>, VfsError> {
        self.overlay.watch_fds(path)
    }

    /// Whether Carrick's dispatch hooks observe every guest mutation of this
    /// namespace. The writable overlay and immutable lower are private kernel
    /// graph state: guest tasks cannot bypass the dispatcher to mutate either.
    /// This lets inotify use a virtual watch here while bind mounts, whose host
    /// paths may change externally, continue to require native vnode watches.
    pub const fn dispatch_events_complete(&self) -> bool {
        true
    }

    /// Layered rename with optional `RENAME_NOREPLACE` semantics.
    /// Walks the overlay-then-rootfs view to find the source,
    /// materialises the destination in the overlay (copying bytes
    /// from the rootfs if needed), then tombstones the source so the
    /// layered view shows it as gone.
    pub fn rename_with_flags(
        &self,
        from: &str,
        to: &str,
        no_replace: bool,
    ) -> Result<RenameOutcome, VfsError> {
        self.rename_with_flags_and_publish(from, to, no_replace, |_| (), |(), outcome| outcome)
    }

    pub fn rename_with_flags_and_publish<P, R>(
        &self,
        from: &str,
        to: &str,
        no_replace: bool,
        prepare: impl FnOnce(Option<RootFsEntryKind>) -> P,
        publish: impl FnOnce(P, RenameOutcome) -> R,
    ) -> Result<R, VfsError> {
        enum Attempt<R> {
            Upgrade,
            CopyUpSource,
            Complete(R),
        }
        let mut publish = Some(publish);
        let mut prepare = Some(prepare);
        let mut topology_change = false;
        let mut copied_up_source = false;
        loop {
            let attempt = self.with_namespace_batch(&[from, to], topology_change, |permit| {
                let from_parent = permit.parent(from).ok_or(LINUX_EINVAL)?;
                let to_parent = permit.parent(to).ok_or(LINUX_EINVAL)?;
                let from_info = self.admitted_entry_info(from_parent, from);
                let to_info = self.admitted_entry_info(to_parent, to);
                let changes_topology = [&from_info, &to_info].into_iter().any(|info| {
                    info.as_ref().is_some_and(|i| {
                        matches!(
                            i.kind,
                            RootFsEntryKind::Directory | RootFsEntryKind::Symlink
                        )
                    })
                });
                if changes_topology && !permit.topology_exclusive() {
                    return Ok::<Attempt<R>, VfsError>(Attempt::Upgrade);
                }
                if !copied_up_source
                    && let Some(ref src_info) = from_info
                    && !src_info.in_overlay
                    && src_info.in_rootfs
                    && src_info.kind != RootFsEntryKind::Directory
                {
                    if let RenameAdmission::SameObject = self.validate_admitted_rename(
                        from,
                        to,
                        no_replace,
                        src_info,
                        to_info.as_ref(),
                    )? {
                        let prepared = prepare.take().ok_or(LINUX_EINVAL)?(Some(src_info.kind));
                        let publish = publish.take().ok_or(LINUX_EINVAL)?;
                        return Ok(Attempt::Complete(publish(
                            prepared,
                            RenameOutcome::SameObject,
                        )));
                    }
                    return Ok(Attempt::CopyUpSource);
                }
                let prepared =
                    prepare.take().ok_or(LINUX_EINVAL)?(from_info.as_ref().map(|info| info.kind));
                let outcome = self.rename_with_flags_admitted_info(
                    permit, from, to, no_replace, from_info, to_info,
                )?;
                let publish = publish.take().ok_or(LINUX_EINVAL)?;
                Ok(Attempt::Complete(publish(prepared, outcome)))
            })??;
            match attempt {
                Attempt::Upgrade => topology_change = true,
                Attempt::CopyUpSource => {
                    copied_up_source = true;
                    self.copy_up_lower_entry(from)?;
                }
                Attempt::Complete(result) => return Ok(result),
            }
        }
    }

    /// Every effect-free verdict a rename owes before it moves anything, in
    /// the order Linux overlay2 answers them (checked against the Docker
    /// oracle): `EEXIST` for `RENAME_NOREPLACE`, the same-name no-op,
    /// `EISDIR`/`ENOTDIR`, `EXDEV` for a lower-backed directory, then
    /// `ENOTEMPTY` for a non-empty target directory.
    fn validate_admitted_rename(
        &self,
        from: &str,
        to: &str,
        no_replace: bool,
        src_info: &AdmittedEntryInfo,
        dst_info: Option<&AdmittedEntryInfo>,
    ) -> Result<RenameAdmission, VfsError> {
        let dst_kind = dst_info.map(|i| i.kind);
        if dst_kind.is_some() && no_replace {
            return Err(LINUX_EEXIST);
        }
        if from == to {
            return Ok(RenameAdmission::SameObject);
        }
        let src_is_dir = src_info.kind == RootFsEntryKind::Directory;
        match dst_kind.map(|kind| kind == RootFsEntryKind::Directory) {
            Some(true) if !src_is_dir => return Err(LINUX_EISDIR),
            Some(false) if src_is_dir => return Err(LINUX_ENOTDIR),
            _ => {}
        }
        if self.is_lower_backed_directory(from, src_info) {
            return Err(LINUX_EXDEV);
        }
        if dst_kind == Some(RootFsEntryKind::Directory) {
            let entries = crate::fs_backend::layered_directory_entries(
                self.overlay.as_ref(),
                self.rootfs.as_ref(),
                to,
            )
            .map_err(crate::vfs::errno::rootfs_errno)?;
            if !entries.is_empty() {
                return Err(LINUX_ENOTEMPTY);
            }
        }
        Ok(RenameAdmission::Moves)
    }

    /// A directory the immutable lower contributes to: a lower-only
    /// directory, or an upper directory merged over a lower directory whose
    /// children still show through. The layered root has no directory
    /// redirect, so moving one would either drop its lower children (#3577)
    /// or cost a recursive copy-up. Like overlay2 without `redirect_dir`,
    /// rename refuses it with `EXDEV`; `mv`, Go, Python and npm then fall
    /// back to copy and delete.
    ///
    /// An upper directory over a lower FILE of the same name, or over a
    /// non-empty lower directory every child of which is whited out, hides
    /// the lower (as an overlay2 opaque directory does) and still renames. A
    /// merged directory over an EMPTY lower directory is still lower-backed,
    /// as on overlay2.
    fn is_lower_backed_directory(&self, path: &str, info: &AdmittedEntryInfo) -> bool {
        if info.kind != RootFsEntryKind::Directory {
            return false;
        }
        let Some(rootfs) = self.rootfs.as_ref() else {
            return false;
        };
        if !rootfs
            .symlink_metadata(path)
            .is_ok_and(|metadata| metadata.kind == RootFsEntryKind::Directory)
        {
            return false;
        }
        if !info.in_overlay {
            return true;
        }
        let Ok(children) = rootfs.list_dir(path) else {
            // Unreadable lower: never risk dropping it.
            return true;
        };
        let base = path.trim_end_matches('/');
        children.is_empty()
            || children.iter().any(|name| {
                !matches!(
                    self.overlay.lookup_kind(&format!("{base}/{name}")),
                    Some(OverlayEntryKind::Deleted)
                )
            })
    }

    /// The effect-free part of a rename, for a caller that cannot publish a
    /// move (a native caller without the task's open-name index).
    /// [`RenameAdmission::Moves`] means the rename would move an entry; the
    /// same-name no-op and every `Err` are the exact answers
    /// [`Self::rename_with_flags_and_publish`] gives for the same names under
    /// the same admission, so the caller may return them as final.
    pub fn rename_admission(
        &self,
        from: &str,
        to: &str,
        no_replace: bool,
    ) -> Result<RenameAdmission, VfsError> {
        self.with_namespace_batch(&[from, to], false, |permit| {
            let from_parent = permit.parent(from).ok_or(LINUX_EINVAL)?;
            let to_parent = permit.parent(to).ok_or(LINUX_EINVAL)?;
            let src_info = self
                .admitted_entry_info(from_parent, from)
                .ok_or(LINUX_ENOENT)?;
            let dst_info = self.admitted_entry_info(to_parent, to);
            self.validate_admitted_rename(from, to, no_replace, &src_info, dst_info.as_ref())
        })?
    }

    /// [`Self::rename_admission`] for `RENAME_EXCHANGE`: a lower-backed
    /// directory on either side answers `EXDEV`, as overlay2 does.
    pub fn exchange_admission(&self, a: &str, b: &str) -> Result<(), VfsError> {
        self.with_namespace_batch(&[a, b], false, |permit| {
            self.exchange_admitted_check(permit, a, b)
        })?
    }

    fn exchange_admitted_check(
        &self,
        permit: &crate::vfs::namespace_mutation::NamespaceMutationPermit<'_>,
        a: &str,
        b: &str,
    ) -> Result<(), VfsError> {
        for path in [a, b] {
            let parent = permit.parent(path).ok_or(LINUX_EINVAL)?;
            let info = self.admitted_entry_info(parent, path).ok_or(LINUX_ENOENT)?;
            if self.is_lower_backed_directory(path, &info) {
                return Err(LINUX_EXDEV);
            }
        }
        Ok(())
    }

    fn rename_with_flags_admitted_info(
        &self,
        permit: &crate::vfs::namespace_mutation::NamespaceMutationPermit<'_>,
        from: &str,
        to: &str,
        no_replace: bool,
        from_info: Option<AdmittedEntryInfo>,
        to_info: Option<AdmittedEntryInfo>,
    ) -> Result<RenameOutcome, VfsError> {
        let src_info = from_info.ok_or(LINUX_ENOENT)?;
        if let RenameAdmission::SameObject =
            self.validate_admitted_rename(from, to, no_replace, &src_info, to_info.as_ref())?
        {
            return Ok(RenameOutcome::SameObject);
        }
        let src = permit.parent(from).ok_or(LINUX_EINVAL)?;
        let dst = permit.parent(to).ok_or(LINUX_EINVAL)?;
        let rename_res = self.overlay.rename_overlay_entry_at(
            src.parent_fd.as_deref(),
            Some(&src.leaf),
            &src.rel,
            dst.parent_fd.as_deref(),
            Some(&dst.leaf),
            &dst.rel,
        );
        match rename_res {
            Ok(crate::fs_backend::OverlayRenameOutcome::SameObject) => {
                Ok(RenameOutcome::SameObject)
            }
            Ok(crate::fs_backend::OverlayRenameOutcome::Renamed) => {
                let inode = src_info.inode;
                // Drop any origin-inode mapping for an overwritten upper target
                // whose last link was unlinked by `renameat`, so a later inode
                // reuse never inherits the replaced file's lower guest st_ino.
                if let Some(ref dst_info) = to_info
                    && dst_info.in_overlay
                    && (dst_info.kind == RootFsEntryKind::Directory
                        || dst_info.upper_nlink.is_none_or(|n| n <= 1))
                    && let Some(dst_id) = dst_info.inode
                    && Some(dst_id) != inode
                {
                    self.dentry_cache.remove_origin_inode(dst_id);
                }
                // Backend moved the entry (contents included). If the
                // rootfs ALSO has the source path, leave a tombstone so
                // the layered view doesn't resurrect the rootfs copy.
                let rootfs_has_src = src_info.in_rootfs
                    || self
                        .dentry_cache
                        .lower_has_entry(from, self.rootfs.as_ref());
                if rootfs_has_src {
                    if let Err(err) = self.overlay.mark_deleted(from) {
                        // Destination already changed on disk: update dentry
                        // cache so cached lookups match the on-disk state
                        // before returning the error.
                        self.dentry_cache.entry_moved(from, to, inode);
                        return Err(match err {
                            BackendError::Namespace(errno) | BackendError::Host(errno) => errno,
                            _ => LINUX_EINVAL,
                        });
                    }
                }
                self.dentry_cache.entry_moved(from, to, inode);
                Ok(RenameOutcome::Renamed)
            }
            Ok(crate::fs_backend::OverlayRenameOutcome::NotOwned) => Err(LINUX_EINVAL),
            Err(BackendError::Namespace(errno)) => Err(errno),
            Err(_) => Err(LINUX_EINVAL),
        }
    }

    /// Copy a lower-only non-directory entry at `path` into the writable upper
    /// at the same path via the single shared `create_file_from_rootfs` (or
    /// `symlink`) copy-up path, preserving metadata and recording its origin
    /// inode. Takes only a single-parent, non-topology reservation (`[path]`),
    /// matching writable open.
    fn copy_up_lower_entry(&self, path: &str) -> Result<CopyUpResult, VfsError> {
        self.with_namespace_batch(&[path], false, |_permit| {
            self.copy_up_lower_entry_admitted(path, false)
        })?
    }

    fn copy_up_lower_entry_admitted(
        &self,
        path: &str,
        truncate: bool,
    ) -> Result<CopyUpResult, VfsError> {
        match self.overlay.lookup_kind(path) {
            Some(OverlayEntryKind::Deleted) => return Err(LINUX_ENOENT),
            Some(OverlayEntryKind::File | OverlayEntryKind::Dir) => {
                return Ok(CopyUpResult { contents: None });
            }
            None => {}
        }
        let rootfs = self.rootfs.as_ref().ok_or(LINUX_ENOENT)?;
        let lower_real = rootfs.immutable_real_stat(path, false);
        let metadata = rootfs
            .symlink_metadata(path)
            .map_err(crate::vfs::errno::rootfs_errno)?;
        let map_backend_err = |err: BackendError| match err {
            BackendError::Namespace(errno) | BackendError::Host(errno) => errno,
            _ => LINUX_EINVAL,
        };
        // The lower's owner and times travel with the copy (#3615): a regular
        // file's are applied to the staged copy before its name is bound.
        let owner = lower_real
            .as_ref()
            .filter(|st| st.uid != carrick_abi::NsUid::ROOT || st.gid != carrick_abi::NsGid::ROOT)
            .map(|st| (st.uid, st.gid));
        let times =
            lower_real
                .as_ref()
                .filter(|_| !truncate)
                .map(|st| crate::fs_backend::CopyUpTimes {
                    atime: st.atime,
                    mtime: st.mtime,
                });
        let contents = match metadata.kind {
            RootFsEntryKind::Directory => return Err(LINUX_EISDIR),
            RootFsEntryKind::Symlink => {
                let target = rootfs
                    .read_link(path)
                    .map_err(crate::vfs::errno::rootfs_errno)?;
                self.overlay
                    .symlink(&target, path)
                    .map_err(map_backend_err)?;
                if let Some((uid, gid)) = owner {
                    match self.overlay.set_owner(path, Some(uid), Some(gid)) {
                        Ok(()) | Err(BackendError::Unsupported) => {}
                        Err(err) => return Err(map_backend_err(err)),
                    }
                }
                if let Some(times) = times {
                    let _ =
                        self.overlay
                            .set_times(path, Some(times.atime), Some(times.mtime), true);
                }
                None
            }
            RootFsEntryKind::File
            | RootFsEntryKind::CharDevice
            | RootFsEntryKind::Fifo
            | RootFsEntryKind::Socket => {
                let mode = lower_real
                    .as_ref()
                    .map(|st| st.mode)
                    .unwrap_or(metadata.mode);
                let data: Arc<[u8]> = if truncate {
                    Arc::from(&[][..])
                } else {
                    rootfs
                        .read_shared(path)
                        .map_err(crate::vfs::errno::rootfs_errno)?
                };
                // The lower's guest-visible xattrs travel with the copy
                // (#3963): a metadata change must never drop them.
                let xattrs = self.lower_guest_xattrs(rootfs, path)?;
                self.overlay
                    .create_file_from_rootfs(
                        path,
                        Arc::clone(&data),
                        crate::fs_backend::CopyUpMetadata {
                            mode,
                            owner,
                            times,
                            xattrs,
                        },
                    )
                    .map_err(map_backend_err)?;
                Some(data)
            }
        };
        self.dentry_cache.entry_created(path, None);
        let upper_inode = self.path_inode_identity(path);
        if let (Some(upper_id), Some(lower_st)) = (upper_inode, lower_real.as_ref()) {
            self.dentry_cache
                .record_origin_inode(upper_id, lower_st.ino);
        }
        self.dentry_cache.inode_changed(path, upper_inode);
        Ok(CopyUpResult { contents })
    }

    /// The guest-visible extended attributes (`user.*`, never Carrick's
    /// own) of the immutable-lower entry at `path`, for a copy-up.
    fn lower_guest_xattrs(
        &self,
        rootfs: &RootFs,
        path: &str,
    ) -> Result<Vec<(String, Vec<u8>)>, VfsError> {
        let Some(lower) = rootfs.immutable_backend() else {
            return Ok(Vec::new());
        };
        let names = match lower.list_xattr(path, false) {
            Ok(names) => names,
            Err(errno) if errno == carrick_abi::LINUX_EOPNOTSUPP => return Ok(Vec::new()),
            Err(errno) => return Err(errno),
        };
        let mut xattrs = Vec::with_capacity(names.len());
        for name in names {
            match lower.get_xattr(path, &name, false) {
                Ok(value) => xattrs.push((name, value)),
                // Removed between the list and the read: nothing to carry.
                Err(errno) if errno == carrick_abi::LINUX_ENODATA => {}
                Err(errno) => return Err(errno),
            }
        }
        Ok(xattrs)
    }

    /// Atomically EXCHANGE the two entries `a` and `b` (`renameat2(2)`
    /// `RENAME_EXCHANGE`): each path ends up referring to what the other named,
    /// with all metadata following the entry. BOTH must exist in the layered
    /// view (the dispatcher returns ENOENT otherwise); any rootfs-only side is
    /// materialised into the writable backend first so the backend's atomic
    /// swap operates on two backend-owned entries, then a tombstone hides the
    /// resurrectable rootfs copy.
    pub fn exchange_with_flags(&self, a: &str, b: &str) -> Result<(), VfsError> {
        self.exchange_with_flags_and_publish(a, b, || (), |()| ())?;
        Ok(())
    }

    pub fn exchange_with_flags_and_publish<P, R>(
        &self,
        a: &str,
        b: &str,
        prepare: impl FnOnce() -> P,
        publish: impl FnOnce(P) -> R,
    ) -> Result<R, VfsError> {
        enum ExchangeAttempt<R> {
            CopyUpA,
            CopyUpB,
            Complete(R),
        }
        let mut prepare = Some(prepare);
        let mut publish = Some(publish);
        let mut copied_a = false;
        let mut copied_b = false;
        loop {
            let attempt = self.with_paths_topology_admission(&[a, b], |permit| {
                self.exchange_admitted_check(permit, a, b)?;
                let a_parent = permit.parent(a).ok_or(LINUX_EINVAL)?;
                let b_parent = permit.parent(b).ok_or(LINUX_EINVAL)?;
                let a_info = self.admitted_entry_info(a_parent, a).ok_or(LINUX_ENOENT)?;
                let b_info = self.admitted_entry_info(b_parent, b).ok_or(LINUX_ENOENT)?;
                if !copied_a && !a_info.in_overlay && a_info.in_rootfs {
                    return Ok::<ExchangeAttempt<R>, VfsError>(ExchangeAttempt::CopyUpA);
                }
                if !copied_b && !b_info.in_overlay && b_info.in_rootfs {
                    return Ok(ExchangeAttempt::CopyUpB);
                }
                let prepared = prepare.take().ok_or(LINUX_EINVAL)?();
                self.exchange_with_flags_admitted(a, b)?;
                let publish = publish.take().ok_or(LINUX_EINVAL)?;
                Ok(ExchangeAttempt::Complete(publish(prepared)))
            })??;
            match attempt {
                ExchangeAttempt::CopyUpA => {
                    copied_a = true;
                    self.copy_up_lower_entry(a)?;
                }
                ExchangeAttempt::CopyUpB => {
                    copied_b = true;
                    self.copy_up_lower_entry(b)?;
                }
                ExchangeAttempt::Complete(result) => return Ok(result),
            }
        }
    }

    fn exchange_with_flags_admitted(&self, a: &str, b: &str) -> Result<(), VfsError> {
        match self.overlay.exchange_overlay_entries(a, b) {
            Ok(true) => {
                let inode_a = self.path_inode_identity(a);
                let inode_b = self.path_inode_identity(b);
                self.dentry_cache.entry_exchanged(a, b, inode_a, inode_b);
                Ok(())
            }
            // Backend couldn't own both sides even after copy-up (Ok(false)),
            // or has no swap primitive (Unsupported), or the swap I/O failed:
            // surface a coherent errno rather than corrupt the namespace.
            Ok(false) | Err(_) => Err(LINUX_EINVAL),
        }
    }

    /// Layered "is this path a directory" check. Used by the
    /// dispatcher to validate mkdir/rename parent paths.
    pub fn is_directory(&self, path: &str) -> bool {
        if self.dentry_cache.has_dir(path) {
            return true;
        }
        match self.overlay.lookup_kind(path) {
            Some(OverlayEntryKind::Dir) => return true,
            Some(OverlayEntryKind::File) => return false,
            Some(OverlayEntryKind::Deleted) => return false,
            None => {}
        }
        if !self.dentry_cache.has_lower_dir(path) {
            return false;
        }
        self.rootfs
            .as_ref()
            .and_then(|r| r.metadata(path).ok())
            .map(|m| m.kind == RootFsEntryKind::Directory)
            .unwrap_or(false)
    }

    pub(crate) fn resolved_parent(&self, path: &str) -> Result<ResolvedParent, VfsError> {
        let path_obj = std::path::Path::new(path);
        let leaf = CString::new(guest_leaf(path_obj)?).map_err(|_| LINUX_EINVAL)?;
        let parent_path = path_obj.parent().and_then(|p| p.to_str()).unwrap_or("/");
        let parent_path = if parent_path.is_empty() {
            "/"
        } else {
            parent_path
        };
        let parent_fd = if self.overlay.serves_dentry_cache() {
            Some(self.dentry_cache.get_or_open_dir_fd(
                parent_path,
                self.overlay.as_ref(),
                self.rootfs.as_ref(),
            )?)
        } else {
            if !self.is_directory(parent_path) {
                return Err(LINUX_ENOENT);
            }
            None
        };
        let rel = crate::fs_backend::NormalizedRelPath::from_normalized_str(path);
        Ok(ResolvedParent {
            parent_fd,
            leaf,
            rel,
        })
    }

    pub fn with_mkdir_transaction<R, E>(
        &self,
        path: &str,
        operation: impl FnOnce(
            &crate::vfs::namespace_mutation::NamespaceMutationPermit<'_>,
        ) -> Result<R, E>,
    ) -> Result<Result<R, E>, LinuxErrno> {
        self.check_mkdir_target(path)?;
        self.with_namespace_batch(&[path], true, operation)
    }

    /// Reject an attempt to create the filesystem root after confirming that
    /// the layered namespace still resolves it. Root has no parent/leaf pair,
    /// so it cannot enter the ordinary namespace-mutation transaction.
    fn check_mkdir_target(&self, path: &str) -> Result<(), VfsError> {
        let mut components = std::path::Path::new(path).components();
        if matches!(components.next(), Some(std::path::Component::RootDir))
            && components.next().is_none()
        {
            self.lookup(path)?;
            return Err(LINUX_EEXIST);
        }
        Ok(())
    }

    pub fn mkdir_admitted(
        &self,
        permit: &crate::vfs::namespace_mutation::NamespaceMutationPermit<'_>,
        path: &str,
        mode: u32,
    ) -> Result<(), VfsError> {
        let parent = permit.parent(path).ok_or(LINUX_EINVAL)?;
        if let Some(ref pfd) = parent.parent_fd {
            // A raw `libc::fstatat`, not the counted `host_fstatat!` macro (that
            // macro is private to the host backend), so this is the only thing
            // that puts it on the amplification counter. Gate it exactly like
            // the macro sites: `cfg(test)` alone is false when carrick-vfs is
            // compiled as a dependency of carrick-runtime's test binary, which
            // is where `test_mkdirat_under_resolved_parent_zero_openat_budget`
            // reads the count from.
            #[cfg(any(test, feature = "test-support"))]
            crate::fs_backend::host::record_test_host_stat();
            let mut st: libc::stat = unsafe { core::mem::zeroed() };
            let rc = unsafe {
                libc::fstatat(
                    pfd.as_raw_fd(),
                    parent.leaf.as_ptr(),
                    &mut st,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            };
            if rc == 0 {
                let leaf_str = parent.leaf.to_str().unwrap_or("");
                if !self.overlay.has_whiteout_in_dir(pfd.as_raw_fd(), leaf_str) {
                    return Err(LINUX_EEXIST);
                }
            } else if self
                .dentry_cache
                .lower_has_entry(path, self.rootfs.as_ref())
            {
                return Err(LINUX_EEXIST);
            }
            self.overlay
                .make_dir_at(Some(pfd), Some(&parent.leaf), &parent.rel, mode)
                .map_err(|_| carrick_abi::LINUX_EINVAL)?;
            self.dentry_cache.entry_created(path, None);
            return Ok(());
        }

        match self.overlay.lookup_kind(path) {
            Some(OverlayEntryKind::Dir) | Some(OverlayEntryKind::File) => {
                return Err(LINUX_EEXIST);
            }
            Some(OverlayEntryKind::Deleted) => {}
            None => {
                if self
                    .dentry_cache
                    .lower_has_entry(path, self.rootfs.as_ref())
                {
                    return Err(LINUX_EEXIST);
                }
            }
        }
        self.overlay
            .make_dir_at(None, Some(&parent.leaf), &parent.rel, mode)
            .map_err(|_| carrick_abi::LINUX_EINVAL)?;
        self.dentry_cache.entry_created(path, None);
        Ok(())
    }
}

pub struct ResolvedParent {
    pub parent_fd: Option<Arc<OwnedFd>>,
    pub leaf: CString,
    pub rel: crate::fs_backend::NormalizedRelPath,
}

impl Default for RootFsVfs {
    fn default() -> Self {
        Self::new()
    }
}

impl Vfs for RootFsVfs {
    /// Overlay-first lookup. The writable overlay shadows the
    /// rootfs for tombstoned paths and overlay-owned entries; if
    /// neither layer has the path, return ENOENT.
    fn lookup(&self, path: &str) -> Result<Metadata, VfsError> {
        if path.split('/').any(|c| c.len() > 255) {
            return Err(LINUX_ENAMETOOLONG);
        }
        // The filesystem root always exists as a directory. Resolve it
        // here so root-relative metadata (statfs("/"), open("/"),
        // mkdir parent checks) works regardless of whether the rootfs
        // layer is present — under `--fs host` it is dropped after the
        // disk is seeded, and the host backend deliberately refuses to
        // treat its sandbox root as a lookupable entry.
        if path.is_empty() || path == "/" {
            return Ok(Metadata {
                kind: EntryKind::Directory,
                mode: 0o755,
                size: 0,
                uid: 0,
                gid: 0,
                mtime_secs: 0,
                mtime_nanos: 0,
            });
        }
        if self.overlay.serves_dentry_cache() {
            match self.dentry_stat(path, true) {
                Ok(real) => {
                    let kind = match real.kind {
                        RootFsEntryKind::File => EntryKind::File,
                        RootFsEntryKind::Directory => EntryKind::Directory,
                        RootFsEntryKind::CharDevice => EntryKind::CharDevice,
                        RootFsEntryKind::Fifo => EntryKind::Fifo,
                        RootFsEntryKind::Socket => EntryKind::Socket,
                        RootFsEntryKind::Symlink => EntryKind::Symlink,
                    };
                    return Ok(Metadata {
                        kind,
                        mode: real.mode,
                        size: real.size,
                        uid: real.uid.raw() as libc::uid_t,
                        gid: real.gid.raw() as libc::gid_t,
                        mtime_secs: real.mtime.0,
                        mtime_nanos: real.mtime.1 as u32,
                    });
                }
                Err(LINUX_ENOENT) => return Err(LINUX_ENOENT),
                Err(LINUX_ENOTDIR) => return Err(LINUX_ENOTDIR),
                Err(LINUX_ELOOP) => return Err(LINUX_ELOOP),
                Err(LINUX_ENAMETOOLONG) => return Err(LINUX_ENAMETOOLONG),
                _ => {}
            }
        }
        // One combined backend pass: kind + metadata answered from a single
        // contained open on the host backend (separate `lookup_kind` +
        // `metadata` calls each re-walked the path). Prefer the backend's own
        // metadata (the host backend reads real on-disk mode bits, so
        // executables keep their 0o111); fall back to defaults only if the
        // backend can't produce metadata for an entry it just reported.
        let (entry_kind, backend_md) = self.overlay.lookup_kind_and_metadata(path);
        if let Some(entry) = entry_kind {
            // FIFOs and AF_UNIX socket nodes are reported by the backend as
            // (present, empty) File entries, but their true kind lives in
            // `metadata`. Surface the special kind before the generic File arm.
            if let Some(md) = &backend_md
                && (md.kind == RootFsEntryKind::Fifo || md.kind == RootFsEntryKind::Socket)
            {
                let kind = if md.kind == RootFsEntryKind::Fifo {
                    EntryKind::Fifo
                } else {
                    EntryKind::Socket
                };
                return Ok(Metadata {
                    kind,
                    mode: md.mode,
                    size: 0,
                    uid: 0,
                    gid: 0,
                    mtime_secs: 0,
                    mtime_nanos: 0,
                });
            }
            match entry {
                OverlayEntryKind::Deleted => return Err(LINUX_ENOENT),
                OverlayEntryKind::Dir => {
                    return Ok(Metadata {
                        kind: EntryKind::Directory,
                        mode: backend_md.map(|m| m.mode).unwrap_or(0o755),
                        size: 0,
                        uid: 0,
                        gid: 0,
                        mtime_secs: 0,
                        mtime_nanos: 0,
                    });
                }
                OverlayEntryKind::File => {
                    let size = backend_md
                        .as_ref()
                        .map(|m| m.size as u64)
                        .or_else(|| match self.overlay.lookup(path) {
                            Some(OverlayEntry::File(bytes)) => Some(bytes.len() as u64),
                            _ => None,
                        })
                        .unwrap_or(0);
                    return Ok(Metadata {
                        kind: EntryKind::File,
                        mode: backend_md.map(|m| m.mode).unwrap_or(0o644),
                        size,
                        uid: 0,
                        gid: 0,
                        mtime_secs: 0,
                        mtime_nanos: 0,
                    });
                }
            }
        }
        let rootfs = self.rootfs.as_ref().ok_or(LINUX_ENOENT)?;
        let md = rootfs.metadata(path).map_err(|_| LINUX_ENOENT)?;
        Ok(Metadata {
            kind: match md.kind {
                RootFsEntryKind::File => EntryKind::File,
                RootFsEntryKind::Directory => EntryKind::Directory,
                RootFsEntryKind::Symlink => EntryKind::Symlink,
                RootFsEntryKind::CharDevice => EntryKind::CharDevice,
                RootFsEntryKind::Fifo => EntryKind::Fifo,
                RootFsEntryKind::Socket => EntryKind::Socket,
            },
            mode: md.mode,
            size: md.size as u64,
            uid: 0,
            gid: 0,
            mtime_secs: 0,
            mtime_nanos: 0,
        })
    }

    fn readlink(&self, path: &str) -> Result<std::path::PathBuf, VfsError> {
        // A symlink materialised in the writable overlay (cap-std on
        // --fs host, where the rootfs layer is dropped after seeding).
        if let Some(target) = self.overlay.read_link(path) {
            return Ok(std::path::PathBuf::from(target));
        }
        // A symlink in the immutable rootfs layer (present for --fs memory).
        if let Some(rootfs) = self.rootfs.as_ref() {
            match rootfs.read_link(path) {
                Ok(target) => return Ok(std::path::PathBuf::from(target)),
                Err(crate::rootfs::RootFsError::NotFound(_)) => {}
                Err(_) => return Err(LINUX_ENOENT),
            }
        }
        // Not a symlink in either layer. Linux readlink(2) distinguishes
        // EINVAL (the path EXISTS but isn't a symlink) from ENOENT (no
        // such path) — apt's realpath()/flAbsPath relies on this. Consult
        // the layered view so an existing regular file/dir on the disk
        // overlay yields EINVAL even with the rootfs layer dropped.
        if self.lookup(path).is_ok() {
            Err(carrick_abi::LINUX_EINVAL)
        } else {
            Err(LINUX_ENOENT)
        }
    }

    fn open(
        &self,
        path: &str,
        flags: OpenFlags,
        _ctx: &OpenContext<'_>,
    ) -> Result<VfsHandle, VfsError> {
        let operation = || {
            // Overlay-first: bytes-backed File entries.
            if let Some(entry) = self.overlay.lookup(path) {
                match entry {
                    OverlayEntry::Deleted => return Err(LINUX_ENOENT),
                    OverlayEntry::Dir => return Err(LINUX_EISDIR),
                    OverlayEntry::File(contents) => {
                        if flags.excl && flags.create {
                            return Err(LINUX_EEXIST);
                        }
                        let mut contents = contents;
                        if flags.trunc {
                            contents.clear();
                            if self
                                .overlay
                                .set_file_contents(path, contents.clone())
                                .is_err()
                            {
                                return Err(carrick_abi::LINUX_EINVAL);
                            }
                        }
                        return Ok(VfsHandle::Bytes {
                            path: path.to_string(),
                            contents,
                            status_flags: 0,
                            origin: super::SyntheticOrigin::Blob,
                        });
                    }
                }
            }
            // Rootfs fallthrough — read-only for now.
            if flags.write {
                return Err(LINUX_EROFS);
            }
            let rootfs = self.rootfs.as_ref().ok_or(LINUX_ENOENT)?;
            let bytes = rootfs.read(path).map_err(|_| LINUX_ENOENT)?;
            Ok(VfsHandle::Bytes {
                path: path.to_string(),
                contents: bytes,
                status_flags: 0,
                origin: super::SyntheticOrigin::Blob,
            })
        };
        if flags.trunc {
            self.with_namespace_batch(&[path], false, |_permit| operation())?
        } else {
            operation()
        }
    }

    fn readdir(&self, path: &str) -> Result<Vec<DirEnt>, VfsError> {
        // Layered readdir: rootfs entries minus overlay tombstones,
        // plus overlay-owned entries. Reuse the existing helper.
        match crate::overlay::layered_directory_entries(
            self.overlay.as_ref(),
            self.rootfs.as_ref(),
            path,
        ) {
            Ok(entries) => Ok(entries
                .into_iter()
                .map(|e| DirEnt {
                    name: e.name,
                    kind: match e.metadata.kind {
                        RootFsEntryKind::File => EntryKind::File,
                        RootFsEntryKind::Directory => EntryKind::Directory,
                        RootFsEntryKind::Symlink => EntryKind::Symlink,
                        RootFsEntryKind::CharDevice => EntryKind::CharDevice,
                        RootFsEntryKind::Fifo => EntryKind::Fifo,
                        RootFsEntryKind::Socket => EntryKind::Socket,
                    },
                })
                .collect()),
            Err(_) => Err(LINUX_ENOTDIR),
        }
    }

    fn readdir_bounded(&self, path: &str, limit: usize) -> Result<Vec<DirEnt>, VfsError> {
        let deleted = self
            .overlay
            .deleted_child_names_bounded(path, limit)
            .map_err(|_| LINUX_ENOSYS)?;
        if deleted.len() > limit {
            return Err(LINUX_E2BIG);
        }
        let deleted = deleted
            .into_iter()
            .collect::<std::collections::HashSet<_>>();
        let mut seen = std::collections::HashSet::with_capacity(limit.saturating_add(1));
        let mut out = Vec::with_capacity(limit.saturating_add(1));

        if let Some(rootfs) = self.rootfs.as_ref() {
            match rootfs.directory_entries_bounded(path, limit) {
                Ok(entries) => {
                    for entry in entries {
                        if crate::fs_backend::is_internal_sidecar_name(&entry.name)
                            || deleted.contains(&entry.name)
                        {
                            continue;
                        }
                        let child = if path == "/" {
                            format!("/{}", entry.name)
                        } else {
                            format!("{}/{}", path.trim_end_matches('/'), entry.name)
                        };
                        if self.overlay.shadows(&child) {
                            continue;
                        }
                        seen.insert(entry.name.clone());
                        out.push(DirEnt {
                            name: entry.name,
                            kind: match entry.metadata.kind {
                                RootFsEntryKind::File => EntryKind::File,
                                RootFsEntryKind::Directory => EntryKind::Directory,
                                RootFsEntryKind::Symlink => EntryKind::Symlink,
                                RootFsEntryKind::CharDevice => EntryKind::CharDevice,
                                RootFsEntryKind::Fifo => EntryKind::Fifo,
                                RootFsEntryKind::Socket => EntryKind::Socket,
                            },
                        });
                        if out.len() > limit {
                            return Err(LINUX_E2BIG);
                        }
                    }
                }
                Err(RootFsError::NotFound(_)) => {}
                Err(RootFsError::DirectoryTooLarge(_)) => return Err(LINUX_E2BIG),
                Err(_) => return Err(LINUX_ENOTDIR),
            }
        }

        let upper = self
            .overlay
            .child_names_bounded(path, limit)
            .map_err(|_| LINUX_ENOSYS)?;
        if upper.len() > limit {
            return Err(LINUX_E2BIG);
        }
        for (name, kind, _) in upper {
            if crate::fs_backend::is_internal_sidecar_name(&name)
                || seen.contains(&name)
                || deleted.contains(&name)
            {
                continue;
            }
            seen.insert(name.clone());
            out.push(DirEnt {
                name,
                kind: match kind {
                    RootFsEntryKind::File => EntryKind::File,
                    RootFsEntryKind::Directory => EntryKind::Directory,
                    RootFsEntryKind::Symlink => EntryKind::Symlink,
                    RootFsEntryKind::CharDevice => EntryKind::CharDevice,
                    RootFsEntryKind::Fifo => EntryKind::Fifo,
                    RootFsEntryKind::Socket => EntryKind::Socket,
                },
            });
            if out.len() > limit {
                return Err(LINUX_E2BIG);
            }
        }
        Ok(out)
    }

    fn mkdir(&self, path: &str, mode: u32) -> Result<(), VfsError> {
        self.with_mkdir_transaction(path, |permit| self.mkdir_admitted(permit, path, mode))??;
        Ok(())
    }

    fn unlink(&self, path: &str) -> Result<(), VfsError> {
        self.with_paths_topology_and_entry_admission(&[path], |permit, entries| {
            let parent = permit.parent(path).ok_or(LINUX_EINVAL)?;
            let entry_info = entries
                .first()
                .and_then(|e| e.as_ref())
                .ok_or(LINUX_ENOENT)?;
            if matches!(entry_info.kind, RootFsEntryKind::Directory) {
                return Err(LINUX_EISDIR);
            }
            let inode = entry_info.inode;
            let parent_inode = match permit.parent_identity(path) {
                Some(crate::vfs::namespace_mutation::NamespaceParentIdentity::Host(id)) => {
                    Some(*id)
                }
                _ => {
                    let parent_str = std::path::Path::new(path)
                        .parent()
                        .and_then(|p| p.to_str())
                        .filter(|p| !p.is_empty())
                        .unwrap_or("/");
                    self.path_inode_identity(parent_str)
                }
            };
            if entry_info.in_overlay {
                let _ = self.overlay.remove_entry_at(
                    parent.parent_fd.as_deref(),
                    Some(&parent.leaf),
                    &parent.rel,
                    false,
                    entry_info.kind == RootFsEntryKind::Symlink,
                );
                // Tombstone only if the rootfs also has this path, so a
                // re-create still works.
                let rootfs_has_it = entry_info.in_rootfs
                    || self
                        .dentry_cache
                        .lower_has_entry(path, self.rootfs.as_ref());
                if rootfs_has_it {
                    self.overlay
                        .mark_deleted(path)
                        .map_err(|_| carrick_abi::LINUX_EINVAL)?;
                }
                if entry_info.upper_nlink.is_none_or(|n| n <= 1)
                    && let Some(id) = inode
                {
                    self.dentry_cache.remove_origin_inode(id);
                }
            } else if entry_info.in_rootfs {
                self.overlay
                    .mark_deleted(path)
                    .map_err(|_| carrick_abi::LINUX_EINVAL)?;
            }
            self.dentry_cache.entry_removed(path, inode);
            if let Some(parent_id) = parent_inode {
                self.dentry_cache.invalidate_inode(parent_id);
            }
            Ok(())
        })??;
        Ok(())
    }

    fn rmdir(&self, path: &str) -> Result<(), VfsError> {
        self.with_paths_topology_and_entry_admission(&[path], |permit, entries| {
            let parent = permit.parent(path).ok_or(LINUX_EINVAL)?;
            let entry_info = entries
                .first()
                .and_then(|e| e.as_ref())
                .ok_or(LINUX_ENOENT)?;
            if !matches!(entry_info.kind, RootFsEntryKind::Directory) {
                return Err(LINUX_ENOTDIR);
            }
            // Linux rmdir(2) requires the directory to be empty (ENOTEMPTY
            // otherwise). The layered view must show no surviving children:
            // overlay-owned entries plus rootfs entries that aren't tombstoned.
            let rf_for_empty_check = if !self.dentry_cache.has_lower_dir(path) {
                None
            } else {
                self.rootfs.as_ref()
            };
            if let Ok(entries) = crate::overlay::layered_directory_entries(
                self.overlay.as_ref(),
                rf_for_empty_check,
                path,
            ) && !entries.is_empty()
            {
                return Err(LINUX_ENOTEMPTY);
            }
            let inode = entry_info.inode;
            let parent_inode = match permit.parent_identity(path) {
                Some(crate::vfs::namespace_mutation::NamespaceParentIdentity::Host(id)) => {
                    Some(*id)
                }
                _ => {
                    let parent_str = std::path::Path::new(path)
                        .parent()
                        .and_then(|p| p.to_str())
                        .filter(|p| !p.is_empty())
                        .unwrap_or("/");
                    self.path_inode_identity(parent_str)
                }
            };
            if entry_info.in_overlay {
                let _ = self.overlay.remove_entry_at(
                    parent.parent_fd.as_deref(),
                    Some(&parent.leaf),
                    &parent.rel,
                    true,
                    false,
                );
                let rootfs_has_it = entry_info.in_rootfs
                    || self
                        .dentry_cache
                        .lower_has_entry(path, self.rootfs.as_ref());
                if rootfs_has_it {
                    self.overlay
                        .mark_deleted(path)
                        .map_err(|_| carrick_abi::LINUX_EINVAL)?;
                }
                if let Some(id) = inode {
                    self.dentry_cache.remove_origin_inode(id);
                }
            } else if entry_info.in_rootfs {
                self.overlay
                    .mark_deleted(path)
                    .map_err(|_| carrick_abi::LINUX_EINVAL)?;
            }
            self.dentry_cache.entry_removed(path, inode);
            if let Some(parent_id) = parent_inode {
                self.dentry_cache.invalidate_inode(parent_id);
            }
            Ok(())
        })??;
        Ok(())
    }

    fn rename(&self, from: &str, to: &str) -> Result<(), VfsError> {
        self.rename_with_flags(from, to, false).map(|_| ())
    }

    fn symlink(&self, target: &str, link: &str) -> Result<(), VfsError> {
        self.symlink(target, link).map_err(|e| match e {
            LINUX_EROFS => LINUX_EROFS,
            _ => LINUX_EINVAL,
        })
    }

    fn link(&self, from: &str, to: &str) -> Result<(), VfsError> {
        self.link(from, to).map_err(|e| match e {
            LINUX_EROFS => LINUX_EROFS,
            _ => LINUX_EINVAL,
        })
    }

    fn chmod(&self, path: &str, mode: u32) -> Result<(), VfsError> {
        self.set_mode(path, mode).map_err(|e| match e {
            BackendError::Unsupported => LINUX_EROFS,
            _ => LINUX_EINVAL,
        })
    }

    fn create_socket(&self, path: &str, mode: u32) -> Result<(), VfsError> {
        self.create_socket(path, mode).map_err(|e| match e {
            BackendError::Unsupported => LINUX_EROFS,
            _ => LINUX_EINVAL,
        })
    }

    fn chown(
        &self,
        path: &str,
        uid: Option<carrick_abi::NsUid>,
        gid: Option<carrick_abi::NsGid>,
        _nofollow: bool,
    ) -> Result<(), VfsError> {
        self.set_owner(path, uid, gid).map_err(|e| match e {
            BackendError::Unsupported => LINUX_EROFS,
            _ => LINUX_EINVAL,
        })
    }

    fn set_times(
        &self,
        path: &str,
        atime: Option<(i64, i64)>,
        mtime: Option<(i64, i64)>,
        nofollow: bool,
    ) -> Result<(), VfsError> {
        self.set_times(path, atime, mtime, nofollow)
            .map_err(|e| match e {
                BackendError::Unsupported => LINUX_EROFS,
                _ => LINUX_EINVAL,
            })
    }

    fn truncate(&self, path: &str, len: u64) -> Result<(), VfsError> {
        // The in-memory overlay's truncate; the dispatcher's path truncate of
        // a host-backed rootfs goes through `truncate_path`.
        if len > MAX_IN_MEMORY_FILE_SIZE {
            return Err(LINUX_EFBIG);
        }
        let inode = self.path_inode_identity(path);
        // Materialise the file into the overlay (if it's only in
        // rootfs), then truncate.
        let mut contents = match self.overlay.lookup(path) {
            Some(OverlayEntry::Deleted) => return Err(LINUX_ENOENT),
            Some(OverlayEntry::Dir) => return Err(LINUX_EISDIR),
            Some(OverlayEntry::File(b)) => b,
            None => self
                .rootfs
                .as_ref()
                .ok_or(LINUX_ENOENT)?
                .read(path)
                .map_err(|_| LINUX_ENOENT)?,
        };
        let len = len as usize;
        contents.truncate(len);
        contents.resize(len, 0);
        self.overlay
            .set_file_contents(path, contents)
            .map_err(|_| LINUX_EACCES)?;
        self.dentry_cache.inode_changed(path, inode);
        Ok(())
    }

    fn name(&self) -> &'static str {
        "rootfs"
    }
}

/// The leaf a namespace mutation names in its parent: a guest name, never
/// Carrick's reserved entry ([`crate::fs_backend::path::is_reserved_host_name`]),
/// which answers `ENOENT` as a missing name does (#3748 round 4).
fn guest_leaf(path: &std::path::Path) -> Result<&str, VfsError> {
    let leaf = path.file_name().ok_or(LINUX_ENOENT)?;
    if crate::fs_backend::path::is_reserved_host_name(leaf) {
        return Err(LINUX_ENOENT);
    }
    leaf.to_str().ok_or(LINUX_EINVAL)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admission_retains_backing_cohort_and_replacement_detaches_old_backing() {
        let first_root = tempfile::tempdir().unwrap();
        let second_root = tempfile::tempdir().unwrap();
        let first = HostFsBackend::from_path(first_root.path()).unwrap();
        let first_cohort = Arc::clone(first.cache_coherence());
        let second = HostFsBackend::from_path(second_root.path()).unwrap();
        let second_cohort = Arc::clone(second.cache_coherence());
        let mut vfs = RootFsVfs::new();
        vfs.set_overlay(Box::new(first));
        assert!(Arc::ptr_eq(&vfs.dentry_cache.coherence, &first_cohort));
        let old = vfs.set_overlay(Box::new(second));
        assert!(Arc::ptr_eq(&vfs.dentry_cache.coherence, &second_cohort));
        let before = second_cohort.current_generation();
        old.make_dir("/old-only").unwrap();
        assert_eq!(second_cohort.current_generation(), before);
    }
    use crate::fs_backend::HostFsBackend;
    use crate::fs_backend::{BackendError, HostFdOpen, OverlayEntryKind};
    use crate::rootfs::LayerSource;
    use std::os::fd::IntoRawFd;
    #[cfg(target_os = "macos")]
    use std::os::unix::fs::MetadataExt;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tar::{Builder, EntryType, Header};

    fn rootfs_with_files() -> RootFs {
        let mut buf: Vec<u8> = Vec::new();
        {
            let mut builder = Builder::new(&mut buf);
            for dir in ["etc", "usr", "usr/bin"] {
                let mut h = Header::new_gnu();
                h.set_path(format!("{}/", dir)).unwrap();
                h.set_entry_type(EntryType::Directory);
                h.set_size(0);
                h.set_mode(0o755);
                h.set_cksum();
                builder.append(&h, std::io::empty()).unwrap();
            }
            let entries: &[(&str, &[u8], u32)] = &[
                ("etc/hosts", b"127.0.0.1\tlocalhost\n", 0o644),
                ("usr/bin/true", b"#!/bin/sh\n", 0o755),
            ];
            for (path, body, mode) in entries {
                let mut h = Header::new_gnu();
                h.set_path(path).unwrap();
                h.set_size(body.len() as u64);
                h.set_mode(*mode);
                h.set_cksum();
                builder.append(&h, *body).unwrap();
            }
            builder.finish().unwrap();
        }
        RootFs::from_layers(std::iter::once(LayerSource::Tar(buf))).unwrap()
    }

    mod serial_host {
        #[cfg(target_os = "macos")]
        use super::*;

        #[cfg(target_os = "macos")]
        fn host_lower_vfs(lower: &std::path::Path, upper: &std::path::Path) -> RootFsVfs {
            let rootfs = RootFs::from_immutable_host_dir(lower).unwrap();
            let mut overlay = HostFsBackend::from_path(upper).unwrap();
            overlay.enable_sparse_upper_fast_miss();
            let mut vfs = RootFsVfs::with_rootfs(rootfs);
            vfs.set_overlay(Box::new(overlay));
            vfs
        }

        #[cfg(target_os = "macos")]
        #[test]
        fn immutable_host_lower_merges_shadows_and_tombstones_without_mutation() {
            let lower = tempfile::TempDir::new().unwrap();
            let upper = tempfile::TempDir::new().unwrap();
            std::fs::create_dir_all(lower.path().join("etc/sub")).unwrap();
            std::fs::write(lower.path().join("etc/hosts"), b"lower-hosts\n").unwrap();
            std::fs::write(lower.path().join("etc/sub/lower"), b"lower\n").unwrap();
            std::os::unix::fs::symlink("hosts", lower.path().join("etc/current")).unwrap();

            let vfs = host_lower_vfs(lower.path(), upper.path());
            assert_eq!(vfs.lookup("/etc/hosts").unwrap().kind, EntryKind::File);
            assert_eq!(
                vfs.lookup_nofollow("/etc/current").unwrap().kind,
                EntryKind::Symlink
            );
            assert_eq!(
                vfs.readlink("/etc/current").unwrap(),
                std::path::Path::new("hosts")
            );

            let initial: std::collections::BTreeSet<_> = vfs
                .readdir("/etc")
                .unwrap()
                .into_iter()
                .map(|entry| entry.name)
                .collect();
            assert_eq!(
                initial,
                ["current", "hosts", "sub"]
                    .into_iter()
                    .map(str::to_owned)
                    .collect()
            );

            vfs.overlay
                .set_file_contents("/etc/hosts", b"upper-hosts\n".to_vec())
                .unwrap();
            vfs.overlay
                .set_file_contents("/etc/upper", b"upper\n".to_vec())
                .unwrap();
            match vfs
                .open_for_dispatch("/etc/hosts", false, false, false, false)
                .unwrap()
            {
                OpenDispatchResult::HostFile { host_fd, .. } => {
                    let mut bytes = [0_u8; 32];
                    let count =
                        unsafe { libc::read(host_fd, bytes.as_mut_ptr().cast(), bytes.len()) };
                    unsafe { libc::close(host_fd) };
                    assert_eq!(&bytes[..count as usize], b"upper-hosts\n");
                }
                _ => panic!("host upper shadow must return a host fd"),
            }

            vfs.unlink("/etc/sub/lower").unwrap();
            assert!(vfs.lookup("/etc/sub/lower").is_err());
            assert_eq!(
                vfs.lookup_nofollow("/etc/sub/lower"),
                Err(LINUX_ENOENT),
                "a sparse-upper whiteout must hide the immutable lower from lstat"
            );
            assert_eq!(
                std::fs::read(lower.path().join("etc/sub/lower")).unwrap(),
                b"lower\n",
                "deleting the layered path must not mutate the immutable cache lower"
            );
            assert!(
                vfs.readdir("/etc/sub").unwrap().is_empty(),
                "the sparse upper tombstone must filter the lower directory entry"
            );
        }

        #[cfg(target_os = "macos")]
        #[test]
        fn sparse_upper_ancestor_whiteout_hides_the_immutable_lower_subtree() {
            let lower = tempfile::TempDir::new().unwrap();
            let upper = tempfile::TempDir::new().unwrap();
            std::fs::create_dir_all(lower.path().join("etc/sub")).unwrap();
            std::fs::write(lower.path().join("etc/sub/lower"), b"lower").unwrap();
            let vfs = host_lower_vfs(lower.path(), upper.path());

            vfs.overlay.mark_deleted("/etc").unwrap();

            assert_eq!(
                vfs.lookup_nofollow("/etc/sub/lower"),
                Err(LINUX_ENOENT),
                "a deleted lower directory must hide every descendant"
            );
        }

        #[cfg(target_os = "macos")]
        #[test]
        fn writable_host_lower_open_copies_up_to_a_fork_coherent_host_file() {
            let lower = tempfile::TempDir::new().unwrap();
            let upper = tempfile::TempDir::new().unwrap();
            std::fs::create_dir_all(lower.path().join("work")).unwrap();
            std::fs::write(lower.path().join("work/data"), b"lower-data\n").unwrap();

            let first = host_lower_vfs(lower.path(), upper.path());
            let host_fd = match first
                .open_for_dispatch("/work/data", false, false, false, true)
                .unwrap()
            {
                OpenDispatchResult::HostFile {
                    host_fd,
                    writable: true,
                    ..
                } => host_fd,
                _ => panic!("writable copy-up must return a real host file"),
            };
            assert_eq!(
                unsafe { libc::write(host_fd, b"UPPER".as_ptr().cast(), 5) },
                5
            );
            unsafe { libc::close(host_fd) };

            let second = host_lower_vfs(lower.path(), upper.path());
            let contents = second.overlay.file_contents("/work/data").unwrap();
            assert_eq!(contents, b"UPPER-data\n");
            assert_eq!(
                std::fs::read(lower.path().join("work/data")).unwrap(),
                b"lower-data\n"
            );
        }

        #[cfg(target_os = "macos")]
        #[test]
        fn readonly_immutable_host_lower_open_keeps_a_real_host_file() {
            let lower = tempfile::TempDir::new().unwrap();
            let upper = tempfile::TempDir::new().unwrap();
            std::fs::create_dir_all(lower.path().join("usr/lib")).unwrap();
            std::fs::write(lower.path().join("usr/lib/cache"), b"host-cache\n").unwrap();

            let vfs = host_lower_vfs(lower.path(), upper.path());
            match vfs
                .open_for_dispatch("/usr/lib/cache", false, false, false, false)
                .unwrap()
            {
                OpenDispatchResult::HostFile {
                    host_fd,
                    writable: false,
                    ..
                } => unsafe {
                    libc::close(host_fd);
                },
                _ => panic!("immutable host lower reads must preserve the host fd"),
            }
            assert!(
                !upper.path().join("usr/lib/cache").exists(),
                "a read-only open must not copy the immutable lower into the sparse upper"
            );
        }

        #[cfg(target_os = "macos")]
        #[test]
        fn fast_readonly_open_uses_the_immutable_lower_when_the_sparse_upper_is_absent() {
            use std::io::Read as _;
            use std::os::fd::AsRawFd as _;

            let lower = tempfile::TempDir::new().unwrap();
            let upper = tempfile::TempDir::new().unwrap();
            std::fs::create_dir_all(lower.path().join("usr/lib")).unwrap();
            std::fs::write(lower.path().join("usr/lib/cache"), b"lower-cache").unwrap();
            let vfs = host_lower_vfs(lower.path(), upper.path());

            let ImmutableHostFileOpen::Served { mut file, metadata } =
                vfs.open_immutable_lower_readonly("/usr/lib/cache")
            else {
                panic!("upper-absent lower file should open directly");
            };
            let mut bytes = Vec::new();
            file.read_to_end(&mut bytes).unwrap();
            assert_eq!(bytes, b"lower-cache");
            assert_eq!(metadata.kind, RootFsEntryKind::File);
            assert_eq!(metadata.size, 11);
            assert_eq!(
                metadata.path,
                std::path::Path::new("/usr/lib/cache"),
                "a served HostFile's metadata path is the GUEST-ABSOLUTE path the fd \
             was opened at (OpenDescription::open_path feeds it to execveat \
             AT_EMPTY_PATH); the sandbox-relative `normalize` form made fexecve \
             re-resolve against the caller's cwd"
            );
            let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
            assert_ne!(flags, -1);
            assert_eq!(
                flags & libc::O_ACCMODE,
                libc::O_RDONLY,
                "an immutable-lower file is served with the guest's read-only access mode"
            );
        }

        #[cfg(target_os = "macos")]
        #[test]
        fn fast_readonly_open_refuses_an_upper_shadow() {
            let lower = tempfile::TempDir::new().unwrap();
            let upper = tempfile::TempDir::new().unwrap();
            std::fs::create_dir_all(lower.path().join("usr/lib")).unwrap();
            std::fs::write(lower.path().join("usr/lib/cache"), b"lower-cache").unwrap();
            let vfs = host_lower_vfs(lower.path(), upper.path());
            vfs.overlay
                .set_file_contents("/usr/lib/cache", b"upper-cache".to_vec())
                .unwrap();

            assert!(
                matches!(
                    vfs.open_immutable_lower_readonly("/usr/lib/cache"),
                    ImmutableHostFileOpen::Fallback
                ),
                "a direct lower open must never bypass the writable shadow"
            );
        }

        #[cfg(target_os = "macos")]
        #[test]
        fn fast_readonly_open_proves_a_missing_leaf_below_a_contained_lower_directory() {
            let lower = tempfile::TempDir::new().unwrap();
            let upper = tempfile::TempDir::new().unwrap();
            std::fs::create_dir_all(lower.path().join("usr/lib/locale")).unwrap();
            let vfs = host_lower_vfs(lower.path(), upper.path());

            assert!(matches!(
                vfs.open_immutable_lower_readonly("/usr/lib/locale/C.UTF-8/LC_CTYPE"),
                ImmutableHostFileOpen::Missing
            ));
        }

        #[cfg(target_os = "macos")]
        #[test]
        fn fast_readonly_open_does_not_infer_a_miss_through_a_lower_symlink() {
            let lower = tempfile::TempDir::new().unwrap();
            let upper = tempfile::TempDir::new().unwrap();
            std::fs::create_dir_all(lower.path().join("real")).unwrap();
            std::os::unix::fs::symlink("/real", lower.path().join("jump")).unwrap();
            let vfs = host_lower_vfs(lower.path(), upper.path());

            assert!(matches!(
                vfs.open_immutable_lower_readonly("/jump/missing"),
                ImmutableHostFileOpen::Fallback
            ));
        }

        #[cfg(target_os = "macos")]
        #[test]
        fn rename_between_shared_lower_upper_hardlinks_keeps_both_dentries() {
            let shared = tempfile::tempdir().unwrap();
            std::fs::write(shared.path().join("first-link"), b"payload").unwrap();
            std::fs::hard_link(
                shared.path().join("first-link"),
                shared.path().join("second-link"),
            )
            .unwrap();
            let vfs = host_lower_vfs(shared.path(), shared.path());
            let before = vfs.dentry_stat("/first-link", false).unwrap();

            vfs.rename_with_flags("/first-link", "/second-link", false)
                .unwrap();

            for path in ["/first-link", "/second-link"] {
                let after = vfs.dentry_stat(path, false).unwrap_or_else(|errno| {
                    panic!("{path} disappeared after no-op rename: {errno:?}")
                });
                assert_eq!(after.ino, before.ino);
                assert_eq!(after.nlink, 2);
            }
        }

        #[cfg(target_os = "macos")]
        #[test]
        fn lower_layer_xattr_returns_enodata() {
            let lower = tempfile::TempDir::new().unwrap();
            let upper = tempfile::TempDir::new().unwrap();
            std::fs::create_dir_all(lower.path().join("usr/lib")).unwrap();
            std::fs::write(lower.path().join("usr/lib/libtest.so"), b"elf").unwrap();

            let vfs = host_lower_vfs(lower.path(), upper.path());
            assert_eq!(
                vfs.get_xattr("/usr/lib", "user.x", true),
                Err(carrick_abi::LINUX_ENODATA)
            );
            assert_eq!(
                vfs.get_xattr("/usr/lib/libtest.so", "user.x", true),
                Err(carrick_abi::LINUX_ENODATA)
            );
            assert_eq!(
                vfs.list_xattr("/usr/lib", true).unwrap(),
                Vec::<String>::new()
            );
        }

        #[cfg(target_os = "macos")]
        #[test]
        fn test_namespace_open_work() {
            use crate::fs_backend::host::{
                reset_test_host_openat_count, reset_test_host_parent_fstat_count,
                reset_test_host_stat_count, test_host_openat_count, test_host_parent_fstat_count,
                test_host_stat_count,
            };
            use std::os::fd::FromRawFd;

            // Population is independent of the queried parent and operation count.
            // Keep all returned descriptions alive to catch reuse/dup masquerading
            // as an open: each description must have its own offset.
            for population in [0, 128] {
                for n in [1usize, 8, 32, 128] {
                    for trunc in [false, true] {
                        let upper = tempfile::tempdir().unwrap();
                        std::fs::create_dir_all(upper.path().join("deep/nested/dir")).unwrap();
                        std::fs::write(upper.path().join("deep/nested/dir/file"), b"payload")
                            .unwrap();
                        for i in 0..population {
                            std::fs::create_dir(upper.path().join(format!("unrelated_{i}")))
                                .unwrap();
                        }
                        let mut vfs = RootFsVfs::new();
                        vfs.set_overlay(Box::new(HostFsBackend::from_path(upper.path()).unwrap()));
                        let path = "/deep/nested/dir/file";
                        vfs.resolved_parent(path).unwrap();
                        let warm = vfs
                            .open_for_dispatch(path, false, false, false, true)
                            .unwrap();
                        if let OpenDispatchResult::HostFile { host_fd, .. } = warm {
                            // SAFETY: the dispatch result transfers a newly owned fd.
                            drop(unsafe { OwnedFd::from_raw_fd(host_fd) });
                        } else {
                            panic!("host fixture did not perform a backend open");
                        }
                        reset_test_host_openat_count();
                        reset_test_host_stat_count();
                        reset_test_host_parent_fstat_count();
                        vfs.dentry_cache.reset_host_open_count();
                        let mut descriptions = Vec::new();
                        for _ in 0..n {
                            let result = vfs
                                .open_for_dispatch(path, false, false, trunc, true)
                                .unwrap();
                            let OpenDispatchResult::HostFile {
                                host_fd, metadata, ..
                            } = result
                            else {
                                panic!("host open returned cached bytes");
                            };
                            assert_eq!(metadata.size, if trunc { 0 } else { 7 });
                            // SAFETY: each result transfers ownership to this fixture.
                            descriptions.push(unsafe { OwnedFd::from_raw_fd(host_fd) });
                        }
                        let opens = test_host_openat_count();
                        let stats = test_host_stat_count();
                        let parent_stats = test_host_parent_fstat_count();
                        let parent_opens = vfs.dentry_cache.host_open_count();
                        eprintln!(
                            "OPEN_CENSUS population={population} n={n} trunc={trunc} opens={opens} stats={stats} parent_stats={parent_stats} parent_opens={parent_opens}"
                        );
                        assert_eq!(opens, n as u64, "one real backend open per request");
                        assert_eq!(parent_opens, 0, "warm parent must remain anchored");
                        assert!(
                            stats + parent_stats <= 3 * n as u64,
                            "open must not pre-stat the leaf before its real backend open"
                        );
                        for fd in &descriptions {
                            // SAFETY: retained descriptors are live regular files.
                            assert_eq!(
                                unsafe { libc::lseek(fd.as_raw_fd(), 0, libc::SEEK_CUR) },
                                0
                            );
                            assert_eq!(
                                unsafe { libc::lseek(fd.as_raw_fd(), 1, libc::SEEK_SET) },
                                1
                            );
                        }
                    }
                }
            }
        }

        #[cfg(target_os = "macos")]
        #[test]
        fn test_namespace_mutation_work() {
            use crate::fs_backend::host::{
                reset_test_host_openat_count, reset_test_host_parent_fstat_count,
                reset_test_host_stat_count, test_host_openat_count, test_host_parent_fstat_count,
                test_host_stat_count,
            };
            use crate::vfs::Vfs as _;

            struct MeasurementRecord {
                scale_point: usize,
                op: &'static str,
                opens: u64,
                dentry_opens: u64,
                backend_stats: u64,
                parent_fstats: u64,
                total_metadata: u64,
            }

            let workspace_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .unwrap()
                .parent()
                .unwrap();
            let log_dir = workspace_root.join("target/el1-host-namespace");
            std::fs::create_dir_all(&log_dir).unwrap();
            let log_path = log_dir.join("green-candidate.log");

            let mut records = Vec::new();

            for &n in &[1usize, 8, 32, 128] {
                // 1. Warm Rename under same directory
                {
                    let upper = tempfile::TempDir::new().unwrap();
                    let overlay = HostFsBackend::from_path(upper.path()).unwrap();
                    let mut vfs = RootFsVfs::new();
                    vfs.set_overlay(Box::new(overlay));

                    vfs.mkdir("/deep", 0o755).unwrap();
                    vfs.mkdir("/deep/nested", 0o755).unwrap();
                    vfs.mkdir("/deep/nested/dir", 0o755).unwrap();

                    for i in 0..n {
                        vfs.create_file(&format!("/deep/nested/dir/src_{i}"))
                            .unwrap();
                    }

                    // Warm parent resolution
                    let _ = vfs.resolved_parent("/deep/nested/dir/dummy").unwrap();

                    reset_test_host_openat_count();
                    reset_test_host_stat_count();
                    reset_test_host_parent_fstat_count();
                    vfs.dentry_cache.reset_host_open_count();

                    for i in 0..n {
                        let from = format!("/deep/nested/dir/src_{i}");
                        let to = format!("/deep/nested/dir/dst_{i}");
                        vfs.rename_with_flags(&from, &to, false).unwrap();
                    }

                    let opens = test_host_openat_count();
                    let backend_stats = test_host_stat_count();
                    let parent_fstats = test_host_parent_fstat_count();
                    let total_metadata = backend_stats + parent_fstats;
                    let dentry_opens = vfs.dentry_cache.host_open_count();

                    records.push(MeasurementRecord {
                        scale_point: n,
                        op: "rename_same_dir",
                        opens,
                        dentry_opens,
                        backend_stats,
                        parent_fstats,
                        total_metadata,
                    });

                    // Verify semantics
                    for i in 0..n {
                        assert_eq!(
                            vfs.lookup_nofollow(&format!("/deep/nested/dir/src_{i}")),
                            Err(LINUX_ENOENT)
                        );
                        assert!(
                            vfs.lookup_nofollow(&format!("/deep/nested/dir/dst_{i}"))
                                .is_ok()
                        );
                    }
                }

                // 2. Warm Rename across directories
                {
                    let upper = tempfile::TempDir::new().unwrap();
                    let overlay = HostFsBackend::from_path(upper.path()).unwrap();
                    let mut vfs = RootFsVfs::new();
                    vfs.set_overlay(Box::new(overlay));

                    vfs.mkdir("/a", 0o755).unwrap();
                    vfs.mkdir("/a/src_dir", 0o755).unwrap();
                    vfs.mkdir("/b", 0o755).unwrap();
                    vfs.mkdir("/b/dst_dir", 0o755).unwrap();

                    for i in 0..n {
                        vfs.create_file(&format!("/a/src_dir/file_{i}")).unwrap();
                    }

                    // Warm both parent directories
                    let _ = vfs.resolved_parent("/a/src_dir/dummy").unwrap();
                    let _ = vfs.resolved_parent("/b/dst_dir/dummy").unwrap();

                    reset_test_host_openat_count();
                    reset_test_host_stat_count();
                    reset_test_host_parent_fstat_count();
                    vfs.dentry_cache.reset_host_open_count();

                    for i in 0..n {
                        let from = format!("/a/src_dir/file_{i}");
                        let to = format!("/b/dst_dir/file_{i}");
                        vfs.rename_with_flags(&from, &to, false).unwrap();
                    }

                    let opens = test_host_openat_count();
                    let backend_stats = test_host_stat_count();
                    let parent_fstats = test_host_parent_fstat_count();
                    let total_metadata = backend_stats + parent_fstats;
                    let dentry_opens = vfs.dentry_cache.host_open_count();

                    records.push(MeasurementRecord {
                        scale_point: n,
                        op: "rename_cross_dir",
                        opens,
                        dentry_opens,
                        backend_stats,
                        parent_fstats,
                        total_metadata,
                    });

                    for i in 0..n {
                        assert_eq!(
                            vfs.lookup_nofollow(&format!("/a/src_dir/file_{i}")),
                            Err(LINUX_ENOENT)
                        );
                        assert!(vfs.lookup_nofollow(&format!("/b/dst_dir/file_{i}")).is_ok());
                    }
                }

                // 3. Warm Unlink under deep directory
                {
                    let upper = tempfile::TempDir::new().unwrap();
                    let overlay = HostFsBackend::from_path(upper.path()).unwrap();
                    let mut vfs = RootFsVfs::new();
                    vfs.set_overlay(Box::new(overlay));

                    vfs.mkdir("/deep", 0o755).unwrap();
                    vfs.mkdir("/deep/nested", 0o755).unwrap();
                    vfs.mkdir("/deep/nested/dir", 0o755).unwrap();

                    for i in 0..n {
                        vfs.create_file(&format!("/deep/nested/dir/file_{i}"))
                            .unwrap();
                    }

                    // Warm parent resolution
                    let _ = vfs.resolved_parent("/deep/nested/dir/dummy").unwrap();

                    reset_test_host_openat_count();
                    reset_test_host_stat_count();
                    reset_test_host_parent_fstat_count();
                    vfs.dentry_cache.reset_host_open_count();

                    for i in 0..n {
                        let path = format!("/deep/nested/dir/file_{i}");
                        vfs.unlink(&path).unwrap();
                    }

                    let opens = test_host_openat_count();
                    let backend_stats = test_host_stat_count();
                    let parent_fstats = test_host_parent_fstat_count();
                    let total_metadata = backend_stats + parent_fstats;
                    let dentry_opens = vfs.dentry_cache.host_open_count();

                    records.push(MeasurementRecord {
                        scale_point: n,
                        op: "unlink",
                        opens,
                        dentry_opens,
                        backend_stats,
                        parent_fstats,
                        total_metadata,
                    });

                    for i in 0..n {
                        assert_eq!(
                            vfs.lookup_nofollow(&format!("/deep/nested/dir/file_{i}")),
                            Err(LINUX_ENOENT)
                        );
                    }
                }

                // 4. Cold vs Warm Rename (Scale 1)
                if n == 1 {
                    let upper = tempfile::TempDir::new().unwrap();
                    std::fs::create_dir_all(upper.path().join("cold/sub")).unwrap();
                    std::fs::write(upper.path().join("cold/sub/first"), b"data").unwrap();
                    std::fs::write(upper.path().join("cold/sub/second"), b"data").unwrap();

                    let overlay = HostFsBackend::from_path(upper.path()).unwrap();
                    let mut vfs = RootFsVfs::new();
                    vfs.set_overlay(Box::new(overlay));

                    // Cold rename: parent directory fd not yet opened in dentry_cache
                    reset_test_host_openat_count();
                    reset_test_host_stat_count();
                    reset_test_host_parent_fstat_count();
                    vfs.dentry_cache.reset_host_open_count();

                    vfs.rename_with_flags("/cold/sub/first", "/cold/sub/first_renamed", false)
                        .unwrap();
                    let cold_opens = test_host_openat_count();
                    let cold_backend_stats = test_host_stat_count();
                    let cold_parent_fstats = test_host_parent_fstat_count();
                    let cold_total_metadata = cold_backend_stats + cold_parent_fstats;
                    let cold_dentry_opens = vfs.dentry_cache.host_open_count();

                    records.push(MeasurementRecord {
                        scale_point: 1,
                        op: "rename_cold",
                        opens: cold_opens,
                        dentry_opens: cold_dentry_opens,
                        backend_stats: cold_backend_stats,
                        parent_fstats: cold_parent_fstats,
                        total_metadata: cold_total_metadata,
                    });

                    // Warm rename: parent directory fd already cached
                    reset_test_host_openat_count();
                    reset_test_host_stat_count();
                    reset_test_host_parent_fstat_count();
                    vfs.dentry_cache.reset_host_open_count();

                    vfs.rename_with_flags("/cold/sub/second", "/cold/sub/second_renamed", false)
                        .unwrap();
                    let warm_opens = test_host_openat_count();
                    let warm_backend_stats = test_host_stat_count();
                    let warm_parent_fstats = test_host_parent_fstat_count();
                    let warm_total_metadata = warm_backend_stats + warm_parent_fstats;
                    let warm_dentry_opens = vfs.dentry_cache.host_open_count();

                    records.push(MeasurementRecord {
                        scale_point: 1,
                        op: "rename_warm_after_cold",
                        opens: warm_opens,
                        dentry_opens: warm_dentry_opens,
                        backend_stats: warm_backend_stats,
                        parent_fstats: warm_parent_fstats,
                        total_metadata: warm_total_metadata,
                    });
                }

                // 5. Cold vs Warm Unlink (Scale 1)
                if n == 1 {
                    let upper = tempfile::TempDir::new().unwrap();
                    std::fs::create_dir_all(upper.path().join("cold_unlink/sub")).unwrap();
                    std::fs::write(upper.path().join("cold_unlink/sub/first"), b"data").unwrap();
                    std::fs::write(upper.path().join("cold_unlink/sub/second"), b"data").unwrap();

                    let overlay = HostFsBackend::from_path(upper.path()).unwrap();
                    let mut vfs = RootFsVfs::new();
                    vfs.set_overlay(Box::new(overlay));

                    // Cold unlink: parent directory fd not yet opened in dentry_cache
                    reset_test_host_openat_count();
                    reset_test_host_stat_count();
                    reset_test_host_parent_fstat_count();
                    vfs.dentry_cache.reset_host_open_count();

                    vfs.unlink("/cold_unlink/sub/first").unwrap();
                    let cold_opens = test_host_openat_count();
                    let cold_backend_stats = test_host_stat_count();
                    let cold_parent_fstats = test_host_parent_fstat_count();
                    let cold_total_metadata = cold_backend_stats + cold_parent_fstats;
                    let cold_dentry_opens = vfs.dentry_cache.host_open_count();

                    records.push(MeasurementRecord {
                        scale_point: 1,
                        op: "unlink_cold",
                        opens: cold_opens,
                        dentry_opens: cold_dentry_opens,
                        backend_stats: cold_backend_stats,
                        parent_fstats: cold_parent_fstats,
                        total_metadata: cold_total_metadata,
                    });

                    // Warm unlink: parent directory fd already cached
                    reset_test_host_openat_count();
                    reset_test_host_stat_count();
                    reset_test_host_parent_fstat_count();
                    vfs.dentry_cache.reset_host_open_count();

                    vfs.unlink("/cold_unlink/sub/second").unwrap();
                    let warm_opens = test_host_openat_count();
                    let warm_backend_stats = test_host_stat_count();
                    let warm_parent_fstats = test_host_parent_fstat_count();
                    let warm_total_metadata = warm_backend_stats + warm_parent_fstats;
                    let warm_dentry_opens = vfs.dentry_cache.host_open_count();

                    records.push(MeasurementRecord {
                        scale_point: 1,
                        op: "unlink_warm_after_cold",
                        opens: warm_opens,
                        dentry_opens: warm_dentry_opens,
                        backend_stats: warm_backend_stats,
                        parent_fstats: warm_parent_fstats,
                        total_metadata: warm_total_metadata,
                    });
                }
            }

            let log_content = records
                .iter()
                .map(|r| {
                    format!(
                        "scale_point={} op={} opens={} dentry_opens={} backend_stats={} parent_fstats={} total_metadata={}",
                        r.scale_point, r.op, r.opens, r.dentry_opens, r.backend_stats, r.parent_fstats, r.total_metadata
                    )
                })
                .collect::<Vec<_>>()
                .join("\n")
                + "\n";
            std::fs::write(&log_path, &log_content).unwrap();
            let baseline_path = log_dir.join("baseline-measurements.log");
            std::fs::write(&baseline_path, &log_content).unwrap();
            eprintln!("MEASUREMENTS:\n{log_content}");

            // Now assert structural budgets on every record
            for r in &records {
                if r.op == "rename_cold" {
                    assert_eq!(r.opens, 0);
                    assert_eq!(r.dentry_opens, 2, "cold rename opens /cold and /cold/sub");
                    assert!(r.total_metadata <= 8);
                } else if r.op == "unlink_cold" {
                    assert_eq!(r.opens, 0);
                    assert_eq!(
                        r.dentry_opens, 2,
                        "cold unlink opens /cold_unlink and /cold_unlink/sub"
                    );
                    assert!(r.total_metadata <= 4);
                } else {
                    assert_eq!(
                        r.opens, 0,
                        "{} at scale {} issued {} host openat calls (budget 0)",
                        r.op, r.scale_point, r.opens
                    );
                    assert_eq!(
                        r.dentry_opens, 0,
                        "{} at scale {} issued {} dentry host opens (budget 0)",
                        r.op, r.scale_point, r.dentry_opens
                    );
                    let budget = match r.op {
                        "rename_same_dir" | "rename_cross_dir" | "rename_warm_after_cold" => {
                            (8 * r.scale_point) as u64
                        }
                        "unlink" | "unlink_warm_after_cold" => (3 * r.scale_point) as u64,
                        _ => unreachable!(),
                    };
                    assert!(
                        r.total_metadata <= budget,
                        "{} at scale {} issued {} total metadata calls (budget <= {})",
                        r.op,
                        r.scale_point,
                        r.total_metadata,
                        budget
                    );
                }
            }
            test_namespace_open_work();
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn dentry_kind_does_not_refill_invalidated_metadata() {
        let scratch = tempfile::TempDir::new().unwrap();
        std::fs::write(scratch.path().join("file"), b"x").unwrap();
        std::os::unix::fs::symlink("file", scratch.path().join("link")).unwrap();
        let mut vfs = RootFsVfs::new();
        vfs.set_overlay(Box::new(HostFsBackend::from_path(scratch.path()).unwrap()));
        let resolved = vfs
            .dentry_cache
            .lookup_path("/file", true, &*vfs.overlay, None)
            .unwrap();
        let inode = InodeIdentity::new(resolved.dentry.dev, resolved.dentry.ino);
        vfs.dentry_stat("/file", true).unwrap();
        vfs.notify_inode_changed("", Some(inode));
        assert!(!vfs.dentry_is_dir("/link").unwrap());
        assert!(
            vfs.dentry_cache
                .get_inode_record(inode.dev, inode.ino)
                .is_none(),
            "existence/type resolution must not refresh mutable inode attributes"
        );
        assert!(vfs.dentry_is_dir("/").unwrap());
        assert_eq!(vfs.dentry_is_dir("/missing"), Err(LINUX_ENOENT));
        vfs.unlink("/file").unwrap();
        assert_eq!(vfs.dentry_is_dir("/link"), Err(LINUX_ENOENT));
        vfs.mkdir("/file", 0o755).unwrap();
        assert!(vfs.dentry_is_dir("/link").unwrap());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn host_lookup_nofollow_fast_path_preserves_symlink_and_fifo_types() {
        let scratch = tempfile::TempDir::new().unwrap();
        std::fs::write(scratch.path().join("file"), b"x").unwrap();
        std::os::unix::fs::symlink("file", scratch.path().join("link")).unwrap();
        let fifo = scratch.path().join("fifo");
        let fifo_c = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) }, 0);

        let mut vfs = RootFsVfs::new();
        vfs.set_overlay(Box::new(HostFsBackend::from_path(scratch.path()).unwrap()));

        assert_eq!(vfs.lookup_nofollow("/file").unwrap().kind, EntryKind::File);
        assert_eq!(
            vfs.lookup_nofollow("/link").unwrap().kind,
            EntryKind::Symlink
        );
        assert_eq!(vfs.lookup_nofollow("/fifo").unwrap().kind, EntryKind::Fifo);
    }

    struct MetadataOnlyBackend {
        host_path: tempfile::TempPath,
        lookup_payload_reads: Arc<AtomicUsize>,
        metadata_calls: Arc<AtomicUsize>,
        raw_open_calls: Arc<AtomicUsize>,
        combined_open_calls: Arc<AtomicUsize>,
        size: usize,
        fast_absent: bool,
    }

    struct MetadataOnlyBackendCounters {
        payload_reads: Arc<AtomicUsize>,
        metadata_calls: Arc<AtomicUsize>,
        raw_open_calls: Arc<AtomicUsize>,
        combined_open_calls: Arc<AtomicUsize>,
    }

    impl MetadataOnlyBackend {
        fn new(size: usize) -> (Self, Arc<AtomicUsize>) {
            let (backend, counters) = Self::new_with_counters(size);
            (backend, counters.payload_reads)
        }

        fn new_with_counters(size: usize) -> (Self, MetadataOnlyBackendCounters) {
            let host_path = tempfile::NamedTempFile::new().unwrap().into_temp_path();
            std::fs::write(&host_path, b"x").unwrap();
            let lookup_payload_reads = Arc::new(AtomicUsize::new(0));
            let metadata_calls = Arc::new(AtomicUsize::new(0));
            let raw_open_calls = Arc::new(AtomicUsize::new(0));
            let combined_open_calls = Arc::new(AtomicUsize::new(0));
            (
                Self {
                    host_path,
                    lookup_payload_reads: Arc::clone(&lookup_payload_reads),
                    metadata_calls: Arc::clone(&metadata_calls),
                    raw_open_calls: Arc::clone(&raw_open_calls),
                    combined_open_calls: Arc::clone(&combined_open_calls),
                    size,
                    fast_absent: false,
                },
                MetadataOnlyBackendCounters {
                    payload_reads: lookup_payload_reads,
                    metadata_calls,
                    raw_open_calls,
                    combined_open_calls,
                },
            )
        }
    }

    impl FsBackend for MetadataOnlyBackend {
        fn lookup(&self, _path: &str) -> Option<OverlayEntry> {
            self.lookup_payload_reads.fetch_add(1, Ordering::SeqCst);
            Some(OverlayEntry::File(b"payload".to_vec()))
        }

        fn lookup_kind(&self, _path: &str) -> Option<OverlayEntryKind> {
            Some(OverlayEntryKind::File)
        }

        fn metadata(&self, path: &str) -> Option<RootFsMetadata> {
            self.metadata_calls.fetch_add(1, Ordering::SeqCst);
            Some(RootFsMetadata {
                path: std::path::Path::new(path).to_path_buf(),
                kind: RootFsEntryKind::File,
                mode: 0o644,
                size: self.size,
            })
        }

        fn fast_nofollow_absent(&self, _path: &str) -> bool {
            self.fast_absent
        }

        fn file_contents(&self, _path: &str) -> Option<Vec<u8>> {
            self.lookup_payload_reads.fetch_add(1, Ordering::SeqCst);
            Some(b"payload".to_vec())
        }

        fn make_dir(&self, _path: &str) -> Result<(), BackendError> {
            Err(BackendError::Unsupported)
        }

        fn create_file(&self, _path: &str) -> Result<(), BackendError> {
            Err(BackendError::Unsupported)
        }

        fn set_file_contents(&self, _path: &str, _contents: Vec<u8>) -> Result<(), BackendError> {
            Err(BackendError::Unsupported)
        }

        fn remove_entry(&self, _path: &str) -> bool {
            false
        }

        fn mark_deleted(&self, _path: &str) -> Result<(), BackendError> {
            Err(BackendError::Unsupported)
        }

        fn child_names(&self, _dir: &str) -> Vec<(String, RootFsEntryKind, Option<u64>)> {
            Vec::new()
        }

        fn deleted_child_names(&self, _dir: &str) -> Vec<String> {
            Vec::new()
        }

        fn rename_overlay_entry(
            &self,
            _from: &str,
            _to: &str,
        ) -> Result<crate::fs_backend::OverlayRenameOutcome, BackendError> {
            Ok(crate::fs_backend::OverlayRenameOutcome::NotOwned)
        }

        fn open_raw_fd(
            &self,
            _path: &str,
            write: bool,
            _create: bool,
            _trunc: bool,
        ) -> HostFdOpen<i32> {
            self.raw_open_calls.fetch_add(1, Ordering::SeqCst);
            let mut opts = std::fs::OpenOptions::new();
            opts.read(true);
            if write {
                opts.write(true);
            }
            match opts.open(&self.host_path) {
                Ok(file) => HostFdOpen::Served(file.into_raw_fd()),
                Err(_) => HostFdOpen::Unavailable,
            }
        }

        fn open_raw_fd_with_metadata(
            &self,
            path: &str,
            write: bool,
            _create: bool,
            _trunc: bool,
        ) -> HostFdOpen<(i32, RootFsMetadata)> {
            self.combined_open_calls.fetch_add(1, Ordering::SeqCst);
            let mut opts = std::fs::OpenOptions::new();
            opts.read(true);
            if write {
                opts.write(true);
            }
            let Ok(file) = opts.open(&self.host_path) else {
                return HostFdOpen::Unavailable;
            };
            HostFdOpen::Served((
                file.into_raw_fd(),
                RootFsMetadata {
                    path: std::path::Path::new(path).to_path_buf(),
                    kind: RootFsEntryKind::File,
                    mode: 0o644,
                    size: self.size,
                },
            ))
        }
    }

    #[test]
    fn lookup_rootfs_file() {
        let v = RootFsVfs::with_rootfs(rootfs_with_files());
        let md = v.lookup("/etc/hosts").unwrap();
        assert_eq!(md.kind, EntryKind::File);
        assert!(md.size > 0);
    }

    #[test]
    fn lookup_rootfs_dir() {
        let v = RootFsVfs::with_rootfs(rootfs_with_files());
        let md = v.lookup("/etc").unwrap();
        assert_eq!(md.kind, EntryKind::Directory);
    }

    #[test]
    fn lookup_missing_is_enoent() {
        let v = RootFsVfs::with_rootfs(rootfs_with_files());
        assert_eq!(v.lookup("/no-such"), Err(LINUX_ENOENT));
    }

    #[test]
    fn lookup_overlong_pathname_returns_enametoolong_before_enoent() {
        let v = RootFsVfs::with_rootfs(rootfs_with_files());
        let overlong_component = format!("/tmp/{}", "a".repeat(256));
        assert_eq!(v.lookup(&overlong_component), Err(LINUX_ENAMETOOLONG));
        assert_eq!(
            v.lookup_nofollow(&overlong_component),
            Err(LINUX_ENAMETOOLONG)
        );

        let overlong_path = format!("/{}", "a/".repeat(2048));
        assert!(overlong_path.len() >= 4096);
        // Internal canonical paths may exceed PATH_MAX as long as individual
        // components do not exceed NAME_MAX.
        assert_eq!(v.lookup(&overlong_path), Err(LINUX_ENOENT));
        assert_eq!(v.lookup_nofollow(&overlong_path), Err(LINUX_ENOENT));
    }

    #[test]
    fn lookup_nofollow_uses_authoritative_sparse_upper_miss_without_reprobing_overlay() {
        let (mut backend, counters) = MetadataOnlyBackend::new_with_counters(99);
        backend.fast_absent = true;
        let v = RootFsVfs {
            rootfs: Some(rootfs_with_files()),
            overlay: Box::new(backend),
            dentry_cache: Arc::new(crate::vfs::DentryCache::new(
                false,
                std::sync::Arc::default(),
            )),
            namespace_mutations: Arc::default(),
        };

        let md = v.lookup_nofollow("/etc").unwrap();
        assert_eq!(md.kind, EntryKind::Directory);
        assert_eq!(v.lookup_nofollow("/no-such"), Err(LINUX_ENOENT));
        assert_eq!(counters.payload_reads.load(Ordering::SeqCst), 0);
        assert_eq!(counters.metadata_calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn lookup_overlay_file_uses_metadata_without_loading_contents() {
        let (backend, payload_reads) = MetadataOnlyBackend::new(4 * 1024 * 1024);
        let v = RootFsVfs {
            rootfs: None,
            overlay: Box::new(backend),
            dentry_cache: Arc::new(crate::vfs::DentryCache::new(
                false,
                std::sync::Arc::default(),
            )),
            namespace_mutations: Arc::default(),
        };

        let md = v.lookup("/large.bin").unwrap();

        assert_eq!(md.kind, EntryKind::File);
        assert_eq!(
            payload_reads.load(Ordering::SeqCst),
            0,
            "metadata lookup should not load file contents"
        );
        assert_eq!(md.size, 4 * 1024 * 1024);
    }

    #[test]
    fn open_for_dispatch_prefers_combined_host_fd_metadata() {
        let (backend, counters) = MetadataOnlyBackend::new_with_counters(8 * 1024 * 1024);
        let v = RootFsVfs {
            rootfs: None,
            overlay: Box::new(backend),
            dentry_cache: Arc::new(crate::vfs::DentryCache::new(
                false,
                std::sync::Arc::default(),
            )),
            namespace_mutations: Arc::default(),
        };

        let opened = v
            .open_for_dispatch("/large.bin", false, false, false, false)
            .unwrap();

        match opened {
            OpenDispatchResult::HostFile {
                host_fd, metadata, ..
            } => {
                assert_eq!(metadata.kind, RootFsEntryKind::File);
                assert_eq!(metadata.size, 8 * 1024 * 1024);
                unsafe { libc::close(host_fd) };
            }
            _ => panic!("expected host file"),
        }
        assert_eq!(counters.combined_open_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            counters.metadata_calls.load(Ordering::SeqCst),
            0,
            "combined open should provide metadata without a separate metadata lookup"
        );
        assert_eq!(
            counters.raw_open_calls.load(Ordering::SeqCst),
            0,
            "combined open should replace the separate raw-fd open"
        );
    }

    #[test]
    fn truncate_rejects_unbounded_in_memory_file_growth() {
        let v = RootFsVfs::with_rootfs(rootfs_with_files());

        assert_eq!(
            v.truncate("/etc/hosts", crate::vfs::MAX_IN_MEMORY_FILE_SIZE + 1),
            Err(LINUX_EFBIG)
        );
    }

    #[test]
    fn open_rootfs_file_returns_bytes() {
        let v = RootFsVfs::with_rootfs(rootfs_with_files());
        let h = v
            .open(
                "/etc/hosts",
                OpenFlags {
                    read: true,
                    ..Default::default()
                },
                &OpenContext::default(),
            )
            .unwrap();
        match h {
            VfsHandle::Bytes { contents, .. } => {
                assert!(String::from_utf8_lossy(&contents).contains("localhost"));
            }
            other => panic!("expected Bytes, got {:?}", other),
        }
    }

    #[test]
    fn open_write_to_rootfs_only_is_erofs() {
        let v = RootFsVfs::with_rootfs(rootfs_with_files());
        let result = v.open(
            "/etc/hosts",
            OpenFlags {
                write: true,
                ..Default::default()
            },
            &OpenContext::default(),
        );
        assert_eq!(result, Err(LINUX_EROFS));
    }

    #[test]
    fn overlay_shadows_rootfs() {
        let v = RootFsVfs::with_rootfs(rootfs_with_files());
        v.overlay
            .set_file_contents("/etc/hosts", b"10.0.0.1 myhost\n".to_vec())
            .unwrap();
        let h = v
            .open(
                "/etc/hosts",
                OpenFlags {
                    read: true,
                    ..Default::default()
                },
                &OpenContext::default(),
            )
            .unwrap();
        match h {
            VfsHandle::Bytes { contents, .. } => {
                let s = String::from_utf8_lossy(&contents);
                assert!(s.contains("myhost"), "got: {:?}", s);
                assert!(
                    !s.contains("localhost"),
                    "rootfs leaked through overlay: {:?}",
                    s
                );
            }
            other => panic!("expected Bytes, got {:?}", other),
        }
    }

    #[test]
    fn tombstone_shadows_rootfs() {
        let v = RootFsVfs::with_rootfs(rootfs_with_files());
        v.overlay.mark_deleted("/etc/hosts").unwrap();
        assert_eq!(v.lookup("/etc/hosts"), Err(LINUX_ENOENT));
    }

    #[test]
    fn unlink_tombstones_rootfs_path() {
        let v = RootFsVfs::with_rootfs(rootfs_with_files());
        v.unlink("/etc/hosts").unwrap();
        assert_eq!(v.lookup("/etc/hosts"), Err(LINUX_ENOENT));
    }

    #[test]
    fn unlink_dir_returns_eisdir() {
        let v = RootFsVfs::with_rootfs(rootfs_with_files());
        assert_eq!(v.unlink("/etc"), Err(LINUX_EISDIR));
    }

    #[test]
    fn unlink_missing_returns_enoent() {
        let v = RootFsVfs::with_rootfs(rootfs_with_files());
        assert_eq!(v.unlink("/no-such"), Err(LINUX_ENOENT));
    }

    #[test]
    fn mkdir_then_lookup() {
        let v = RootFsVfs::with_rootfs(rootfs_with_files());
        v.mkdir("/tmp", 0o755).unwrap();
        let md = v.lookup("/tmp").unwrap();
        assert_eq!(md.kind, EntryKind::Directory);
    }

    #[test]
    fn mkdir_existing_root_returns_eexist_without_weakening_empty_path() {
        let v = RootFsVfs::with_rootfs(rootfs_with_files());
        assert_eq!(v.lookup("/").unwrap().kind, EntryKind::Directory);
        assert_eq!(v.mkdir("/", 0o755), Err(LINUX_EEXIST));
        assert_eq!(v.mkdir("///", 0o755), Err(LINUX_EEXIST));
        assert_eq!(v.mkdir("", 0o755), Err(LINUX_ENOENT));
    }

    #[test]
    fn readdir_layered() {
        let v = RootFsVfs::with_rootfs(rootfs_with_files());
        // Add an overlay-owned file.
        v.mkdir("/etc/extras", 0o755).unwrap();
        let entries = v.readdir("/etc").unwrap();
        let names: std::collections::BTreeSet<_> = entries.iter().map(|e| e.name.clone()).collect();
        assert!(names.contains("hosts"));
        assert!(names.contains("extras"));
    }

    #[test]
    fn rename_overlay_file_to_new_path() {
        let v = RootFsVfs::with_rootfs(rootfs_with_files());
        v.overlay
            .set_file_contents("/etc/source", b"hello\n".to_vec())
            .unwrap();
        v.rename_with_flags("/etc/source", "/etc/dest", false)
            .unwrap();
        assert_eq!(v.lookup("/etc/source"), Err(LINUX_ENOENT));
        let md = v.lookup("/etc/dest").unwrap();
        assert_eq!(md.kind, EntryKind::File);
        assert_eq!(md.size, 6);
    }

    #[test]
    fn rename_rootfs_file_promotes_into_overlay() {
        let v = RootFsVfs::with_rootfs(rootfs_with_files());
        v.rename_with_flags("/etc/hosts", "/etc/renamed_hosts", false)
            .unwrap();
        // Source tombstoned in overlay.
        assert_eq!(v.lookup("/etc/hosts"), Err(LINUX_ENOENT));
        // Destination has the same content as the original rootfs file.
        let md = v.lookup("/etc/renamed_hosts").unwrap();
        assert_eq!(md.kind, EntryKind::File);
        assert!(md.size > 0);
    }

    #[test]
    fn rename_with_no_replace_rejects_existing() {
        let v = RootFsVfs::with_rootfs(rootfs_with_files());
        v.overlay
            .set_file_contents("/etc/source", b"x".to_vec())
            .unwrap();
        // /etc/hosts already exists in the rootfs.
        let result = v.rename_with_flags("/etc/source", "/etc/hosts", true);
        assert_eq!(result, Err(LINUX_EEXIST));
    }

    #[test]
    fn rename_missing_source_is_enoent() {
        let v = RootFsVfs::with_rootfs(rootfs_with_files());
        let result = v.rename_with_flags("/etc/no-such", "/etc/dest", false);
        assert_eq!(result, Err(LINUX_ENOENT));
    }

    #[test]
    fn rename_file_over_directory_is_eisdir() {
        let v = RootFsVfs::with_rootfs(rootfs_with_files());
        v.overlay
            .set_file_contents("/etc/source", b"payload".to_vec())
            .unwrap();
        v.overlay.make_dir("/etc/dest").unwrap();

        assert_eq!(
            v.rename_with_flags("/etc/source", "/etc/dest", false),
            Err(LINUX_EISDIR)
        );
    }

    #[test]
    fn rename_directory_over_file_is_enotdir() {
        let v = RootFsVfs::with_rootfs(rootfs_with_files());
        v.overlay.make_dir("/etc/source").unwrap();
        v.overlay
            .set_file_contents("/etc/dest", b"payload".to_vec())
            .unwrap();

        assert_eq!(
            v.rename_with_flags("/etc/source", "/etc/dest", false),
            Err(LINUX_ENOTDIR)
        );
    }

    #[test]
    fn rename_directory_over_nonempty_directory_is_enotempty() {
        let v = RootFsVfs::with_rootfs(rootfs_with_files());
        v.overlay.make_dir("/etc/source").unwrap();
        v.overlay.make_dir("/etc/dest").unwrap();
        v.overlay
            .set_file_contents("/etc/dest/child", b"payload".to_vec())
            .unwrap();

        assert_eq!(
            v.rename_with_flags("/etc/source", "/etc/dest", false),
            Err(LINUX_ENOTEMPTY)
        );
    }

    #[test]
    fn open_for_dispatch_overlay_file() {
        let v = RootFsVfs::with_rootfs(rootfs_with_files());
        v.overlay
            .set_file_contents("/etc/scratch", b"overlay\n".to_vec())
            .unwrap();
        let result = v
            .open_for_dispatch("/etc/scratch", false, false, false, true)
            .unwrap();
        // Memory-overlay opens return a shared, copy-on-write-style
        // RootFsBackedFile (no eager byte clone). A freshly set file is all
        // `base`, with no dirty write deltas yet.
        match result {
            OpenDispatchResult::RootFsBackedFile {
                contents, writable, ..
            } => {
                assert_eq!(String::from_utf8_lossy(&contents.base), "overlay\n");
                assert!(contents.dirty.is_empty());
                assert!(writable);
            }
            _ => panic!("expected RootFsBackedFile"),
        }
    }

    #[test]
    fn open_for_dispatch_rootfs_file_with_writable_promotes() {
        let v = RootFsVfs::with_rootfs(rootfs_with_files());
        let result = v
            .open_for_dispatch("/etc/hosts", false, false, false, true)
            .unwrap();
        // A writable open of a rootfs file is promoted into the overlay, now
        // as a RootFsBackedFile: the overlay entry shares the rootfs bytes
        // (lazy copy-up) instead of eagerly cloning a Vec.
        match result {
            OpenDispatchResult::RootFsBackedFile { writable, .. } => assert!(writable),
            _ => panic!("expected RootFsBackedFile"),
        }
        // Promotion happened: the overlay now has /etc/hosts.
        assert!(matches!(
            v.overlay.lookup("/etc/hosts"),
            Some(OverlayEntry::File(_))
        ));
    }

    #[test]
    fn open_for_dispatch_directory_reports_the_directory_without_listing_it() {
        let v = RootFsVfs::with_rootfs(rootfs_with_files());
        v.mkdir("/etc/extras", 0o755).unwrap();
        let result = v
            .open_for_dispatch("/etc", false, false, false, false)
            .unwrap();
        match result {
            OpenDispatchResult::Directory { metadata } => {
                assert_eq!(metadata.kind, RootFsEntryKind::Directory);
                assert_eq!(metadata.path, std::path::Path::new("/etc"));
            }
            _ => panic!("expected Directory"),
        }
        // The listing is the dispatcher's job at getdents time; the merge
        // it will take is the layered one.
        let names: std::collections::BTreeSet<_> = crate::overlay::layered_directory_entries(
            v.overlay.as_ref(),
            v.rootfs.as_ref(),
            "/etc",
        )
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
        assert!(names.contains("hosts"));
        assert!(names.contains("extras"));
    }

    #[test]
    fn open_for_dispatch_not_found_create_signals_caller() {
        let v = RootFsVfs::with_rootfs(rootfs_with_files());
        let result = v
            .open_for_dispatch("/etc/new", true, false, false, true)
            .unwrap();
        assert!(matches!(result, OpenDispatchResult::NotFoundCreate));
    }

    #[test]
    fn open_for_dispatch_host_file_uses_raw_fd_without_loading_contents() {
        let (backend, payload_reads) = MetadataOnlyBackend::new(4 * 1024 * 1024);
        // Force the interleaving with the same-size metadata lookup fixture:
        // both are alive, then the other fixture is dropped before this open.
        // Its cleanup must not unlink the backing file owned by this backend.
        let (other_backend, _) = MetadataOnlyBackend::new(4 * 1024 * 1024);
        drop(other_backend);
        let v = RootFsVfs {
            rootfs: None,
            overlay: Box::new(backend),
            dentry_cache: Arc::new(crate::vfs::DentryCache::new(
                false,
                std::sync::Arc::default(),
            )),
            namespace_mutations: Arc::default(),
        };

        let result = v
            .open_for_dispatch("/large.bin", false, false, false, false)
            .unwrap();

        match result {
            OpenDispatchResult::HostFile {
                host_fd, metadata, ..
            } => {
                unsafe {
                    libc::close(host_fd);
                }
                assert_eq!(metadata.size, 4 * 1024 * 1024);
            }
            _ => panic!("expected host-backed file"),
        }
        assert_eq!(
            payload_reads.load(Ordering::SeqCst),
            0,
            "host-backed open should not load file contents before returning the raw fd"
        );
    }

    #[test]
    fn open_for_dispatch_excl_on_existing_is_eexist() {
        let v = RootFsVfs::with_rootfs(rootfs_with_files());
        let result = v.open_for_dispatch("/etc/hosts", true, true, false, true);
        assert_eq!(result.err(), Some(LINUX_EEXIST));
    }

    #[test]
    fn mkdir_layered_eexist() {
        let v = RootFsVfs::with_rootfs(rootfs_with_files());
        // Rootfs has /etc; mkdir of an existing path is EEXIST.
        assert_eq!(v.mkdir("/etc", 0o755), Err(LINUX_EEXIST));
    }

    #[test]
    fn mkdir_no_parent_is_enoent() {
        let v = RootFsVfs::with_rootfs(rootfs_with_files());
        assert_eq!(v.mkdir("/no-such-parent/sub", 0o755), Err(LINUX_ENOENT));
    }

    #[test]
    fn mkdir_file_parent_is_enoent() {
        let v = RootFsVfs::with_rootfs(rootfs_with_files());
        assert_eq!(v.mkdir("/etc/hosts/sub", 0o755), Err(LINUX_ENOENT));
    }

    #[test]
    fn is_directory_layered() {
        let v = RootFsVfs::with_rootfs(rootfs_with_files());
        assert!(v.is_directory("/etc"));
        assert!(!v.is_directory("/etc/hosts"));
        assert!(!v.is_directory("/no-such"));
        v.mkdir("/var/tmp", 0o755).unwrap_or_default();
    }

    #[test]
    fn open_overlay_trunc_clears_bytes() {
        let v = RootFsVfs::with_rootfs(rootfs_with_files());
        v.overlay
            .set_file_contents("/etc/hosts", b"original\n".to_vec())
            .unwrap();
        let h = v
            .open(
                "/etc/hosts",
                OpenFlags {
                    write: true,
                    trunc: true,
                    ..Default::default()
                },
                &OpenContext::default(),
            )
            .unwrap();
        match h {
            VfsHandle::Bytes { contents, .. } => assert!(contents.is_empty()),
            other => panic!("expected Bytes, got {:?}", other),
        }
        // Confirm the overlay was also truncated.
        let md = v.lookup("/etc/hosts").unwrap();
        assert_eq!(md.size, 0);
    }

    #[test]
    fn test_rootfs_vfs_create_node_kinds_after_negative_lookup() {
        let scratch = tempfile::tempdir().unwrap();
        let mut vfs = RootFsVfs::new();
        vfs.set_overlay(Box::new(HostFsBackend::from_path(scratch.path()).unwrap()));

        // 1. Regular file
        assert!(vfs.dentry_stat("/file", false).is_err());
        vfs.create_file("/file").unwrap();
        vfs.set_mode("/file", 0o644).unwrap();
        let st_file = vfs
            .dentry_stat("/file", false)
            .expect("file must be present immediately after creation");
        assert_eq!(st_file.kind, RootFsEntryKind::File);
        assert_ne!(st_file.ino, 0);
        assert_eq!(st_file.mode & 0o777, 0o644);

        // 2. Directory
        assert!(vfs.dentry_stat("/dir", false).is_err());
        vfs.mkdir("/dir", 0o755).unwrap();
        let st_dir = vfs
            .dentry_stat("/dir", false)
            .expect("dir must be present immediately after creation");
        assert_eq!(st_dir.kind, RootFsEntryKind::Directory);
        assert_ne!(st_dir.ino, 0);
        assert_eq!(st_dir.mode & 0o777, 0o755);

        // 3. Symlink
        assert!(vfs.dentry_stat("/link", false).is_err());
        vfs.symlink("/file", "/link").unwrap();
        let st_link = vfs
            .dentry_stat("/link", false)
            .expect("symlink must be present immediately after creation");
        assert_eq!(st_link.kind, RootFsEntryKind::Symlink);
        assert_ne!(st_link.ino, 0);
        assert_eq!(vfs.dentry_readlink("/link").unwrap(), "/file");

        // 4. FIFO
        assert!(vfs.dentry_stat("/fifo", false).is_err());
        vfs.create_fifo("/fifo", 0o620).unwrap();
        let st_fifo = vfs
            .dentry_stat("/fifo", false)
            .expect("fifo must be present immediately after creation");
        assert_eq!(st_fifo.kind, RootFsEntryKind::Fifo);
        assert_ne!(st_fifo.ino, 0);
        assert_eq!(st_fifo.mode & 0o777, 0o620);

        // 5. Socket
        assert!(vfs.dentry_stat("/sock", false).is_err());
        vfs.create_socket("/sock", 0o660).unwrap();
        let st_sock = vfs
            .dentry_stat("/sock", false)
            .expect("socket must be present immediately after creation");
        assert_eq!(st_sock.kind, RootFsEntryKind::Socket);
        assert_ne!(st_sock.ino, 0);
        assert_eq!(st_sock.mode & 0o777, 0o660);

        // 6. Hard link
        assert!(vfs.dentry_stat("/hardlink", false).is_err());
        vfs.link("/file", "/hardlink").unwrap();
        let st_hl = vfs
            .dentry_stat("/hardlink", false)
            .expect("hardlink must be present");
        assert_eq!(st_hl.ino, st_file.ino);

        // 7. Unlink
        vfs.unlink("/hardlink").unwrap();
        assert!(vfs.dentry_stat("/hardlink", false).is_err());

        // 8. Rmdir
        vfs.rmdir("/dir").unwrap();
        assert!(vfs.dentry_stat("/dir", false).is_err());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn rename_between_host_hardlinks_keeps_both_dentries() {
        let scratch = tempfile::tempdir().unwrap();
        let mut vfs = RootFsVfs::new();
        vfs.set_overlay(Box::new(HostFsBackend::from_path(scratch.path()).unwrap()));

        vfs.create_file("/first-link").unwrap();
        vfs.link("/first-link", "/second-link").unwrap();
        let before = vfs.dentry_stat("/first-link", false).unwrap();
        assert_eq!(
            vfs.dentry_stat("/second-link", false).unwrap().ino,
            before.ino
        );

        vfs.rename_with_flags("/first-link", "/second-link", false)
            .unwrap();

        for name in ["first-link", "second-link"] {
            let host = std::fs::metadata(scratch.path().join(name))
                .unwrap_or_else(|error| panic!("host {name} disappeared: {error}"));
            assert_eq!(host.ino(), before.ino);
            assert_eq!(host.nlink(), 2);
        }
        for path in ["/first-link", "/second-link"] {
            let after = vfs
                .dentry_stat(path, false)
                .unwrap_or_else(|errno| panic!("{path} disappeared after no-op rename: {errno:?}"));
            assert_eq!(after.ino, before.ino);
            assert_eq!(after.nlink, 2);
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn rename_noreplace_between_host_hardlinks_returns_eexist_without_mutation() {
        let scratch = tempfile::tempdir().unwrap();
        let mut vfs = RootFsVfs::new();
        vfs.set_overlay(Box::new(HostFsBackend::from_path(scratch.path()).unwrap()));
        vfs.create_file("/first-link").unwrap();
        vfs.link("/first-link", "/second-link").unwrap();

        assert_eq!(
            vfs.rename_with_flags("/first-link", "/second-link", true),
            Err(LINUX_EEXIST)
        );
        for path in ["/first-link", "/second-link"] {
            assert_eq!(vfs.dentry_stat(path, false).unwrap().nlink, 2);
        }
    }

    #[test]
    fn rename_prepare_and_publish_share_the_parent_reservation() {
        use std::sync::{Arc, mpsc};

        let vfs = RootFsVfs::new();
        Vfs::mkdir(&vfs, "/tmp", 0o755).unwrap();
        vfs.create_file("/tmp/first").unwrap();
        vfs.create_file("/tmp/other").unwrap();
        let vfs = Arc::new(vfs);
        let (prepared_tx, prepared_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let (published_tx, published_rx) = mpsc::channel();
        let (release_publish_tx, release_publish_rx) = mpsc::channel();

        let holder_vfs = Arc::clone(&vfs);
        let holder = std::thread::spawn(move || {
            holder_vfs
                .rename_with_flags_and_publish(
                    "/tmp/first",
                    "/tmp/renamed",
                    false,
                    |kind| {
                        assert_eq!(kind, Some(RootFsEntryKind::File));
                        assert!(holder_vfs.lookup("/tmp/first").is_ok());
                        assert!(holder_vfs.lookup("/tmp/renamed").is_err());
                        prepared_tx.send(()).unwrap();
                        release_rx
                            .recv_timeout(std::time::Duration::from_secs(5))
                            .unwrap();
                    },
                    |(), outcome| {
                        assert_eq!(outcome, RenameOutcome::Renamed);
                        assert!(holder_vfs.lookup("/tmp/first").is_err());
                        assert!(holder_vfs.lookup("/tmp/renamed").is_ok());
                        published_tx.send(()).unwrap();
                        release_publish_rx
                            .recv_timeout(std::time::Duration::from_secs(5))
                            .unwrap();
                    },
                )
                .unwrap();
        });
        prepared_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();

        let contender_vfs = Arc::clone(&vfs);
        let (contender_tx, contender_rx) = mpsc::channel();
        let contender = std::thread::spawn(move || {
            contender_vfs
                .rename_with_flags("/tmp/other", "/tmp/other-renamed", false)
                .unwrap();
            contender_tx.send(()).unwrap();
        });
        let observed_waiter = vfs.namespace_mutations.wait_until_contended();
        let contender_entered_during_prepare = contender_rx.try_recv().is_ok();

        // Advance into publication, pause there, and prove the same contender
        // remains excluded until publication itself completes.
        release_tx.send(()).unwrap();
        let publication_started = published_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .is_ok();
        let contender_entered_during_publish = contender_rx.try_recv().is_ok();

        // Always release and join before asserting, so a failure cannot strand
        // either worker in the test harness.
        let _ = release_publish_tx.send(());
        holder.join().unwrap();
        contender.join().unwrap();

        assert!(observed_waiter, "contender never reached parent admission");
        assert!(
            !contender_entered_during_prepare,
            "contender entered during prepare"
        );
        assert!(publication_started, "publication did not begin");
        assert!(
            !contender_entered_during_publish,
            "contender entered during publication"
        );
        assert!(vfs.lookup("/tmp/other-renamed").is_ok());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_rootfs_vfs_fset_owner_and_fset_mode() {
        use std::os::fd::AsFd;
        let scratch = tempfile::tempdir().unwrap();
        let mut vfs = RootFsVfs::new();
        vfs.set_overlay(Box::new(HostFsBackend::from_path(scratch.path()).unwrap()));

        vfs.create_file("/testfile").unwrap();
        let (fd, st, _, _) = vfs.dentry_fast_open("/testfile", true).unwrap();

        // Initial mode and owner
        assert_eq!(st.mode & 0o777, 0o644);
        assert_eq!(st.uid, carrick_abi::NsUid::ROOT);
        assert_eq!(st.gid, carrick_abi::NsGid::ROOT);

        // Mutate mode via fset_mode
        vfs.fset_mode(MutableHostFd(fd.as_fd()), 0o755).unwrap();
        let st2 = vfs.dentry_stat("/testfile", false).unwrap();
        assert_eq!(st2.mode & 0o777, 0o755);

        // Mutate owner via fset_owner
        vfs.fset_owner(
            MutableHostFd(fd.as_fd()),
            Some(carrick_abi::NsUid::new(1001)),
            Some(carrick_abi::NsGid::new(1002)),
        )
        .unwrap();
        let st3 = vfs.dentry_stat("/testfile", false).unwrap();
        assert_eq!(st3.uid, carrick_abi::NsUid::new(1001));
        assert_eq!(st3.gid, carrick_abi::NsGid::new(1002));
    }

    #[test]
    fn rename_lower_file_replaces_upper_atomically_and_preserves_symlink_and_mode() {
        use std::io::Read as _;
        use std::os::unix::fs::PermissionsExt as _;

        let lower = tempfile::tempdir().unwrap();
        let upper = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(lower.path().join("etc")).unwrap();
        std::fs::write(lower.path().join("etc/exec.sh"), b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(
            lower.path().join("etc/exec.sh"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        std::fs::write(lower.path().join("etc/over_link"), b"from-lower\n").unwrap();
        std::os::unix::fs::symlink("exec.sh", lower.path().join("etc/lower_sym")).unwrap();

        let mut vfs =
            RootFsVfs::with_rootfs(RootFs::from_immutable_host_dir(lower.path()).unwrap());
        vfs.set_overlay(Box::new(HostFsBackend::from_path(upper.path()).unwrap()));

        // Existing upper file with an open fd must not be clobbered in-place.
        vfs.set_file_contents("/etc/existing_upper", b"old-upper\n".to_vec())
            .unwrap();
        let (old_fd, old_st, _, _) = vfs.dentry_fast_open("/etc/existing_upper", false).unwrap();
        let src_st = vfs.dentry_stat("/etc/exec.sh", false).unwrap();
        assert_eq!(src_st.mode & 0o777, 0o755);

        vfs.rename_with_flags("/etc/exec.sh", "/etc/existing_upper", false)
            .unwrap();
        assert!(vfs.dentry_stat("/etc/exec.sh", false).is_err());
        let after_st = vfs.dentry_stat("/etc/existing_upper", false).unwrap();
        assert_eq!(after_st.ino, src_st.ino);
        assert_ne!(after_st.ino, old_st.ino);
        assert_eq!(after_st.mode & 0o777, 0o755);
        // The pre-existing open fd still reads the old upper file's bytes.
        let mut old_file = std::fs::File::from(old_fd);
        let mut old_body = Vec::new();
        old_file.read_to_end(&mut old_body).unwrap();
        assert_eq!(old_body, b"old-upper\n");

        // Renaming a lower file over an existing upper symlink succeeds (no ELOOP).
        vfs.symlink("dangling-target", "/etc/upper_sym").unwrap();
        let over_src_st = vfs.dentry_stat("/etc/over_link", false).unwrap();
        vfs.rename_with_flags("/etc/over_link", "/etc/upper_sym", false)
            .unwrap();
        let over_after_st = vfs.dentry_stat("/etc/upper_sym", false).unwrap();
        assert_eq!(over_after_st.kind, RootFsEntryKind::File);
        assert_eq!(over_after_st.ino, over_src_st.ino);

        // Renaming a lower symlink preserves its target and st_ino.
        let sym_before = vfs.dentry_stat("/etc/lower_sym", false).unwrap();
        assert_eq!(sym_before.kind, RootFsEntryKind::Symlink);
        vfs.rename_with_flags("/etc/lower_sym", "/etc/lower_sym.moved", false)
            .unwrap();
        assert!(vfs.dentry_stat("/etc/lower_sym", false).is_err());
        let sym_after = vfs.dentry_stat("/etc/lower_sym.moved", false).unwrap();
        assert_eq!(sym_after.kind, RootFsEntryKind::Symlink);
        assert_eq!(sym_after.ino, sym_before.ino);
        assert_eq!(
            vfs.dentry_readlink("/etc/lower_sym.moved").unwrap(),
            "exec.sh"
        );
    }

    /// #3963: each metadata setter, alone on its own lower-only file, copies
    /// it up first and applies there; the immutable lower's mode, owner,
    /// times and xattrs stay as they were.
    #[test]
    fn metadata_setters_copy_a_lower_file_up_and_keep_the_lower() {
        use std::os::unix::fs::MetadataExt as _;
        const FILES: [&str; 5] = ["mode", "owner", "times", "xattr", "rmxattr"];
        let lower = tempfile::tempdir().unwrap();
        let upper = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(lower.path().join("etc")).unwrap();
        let mut before = Vec::new();
        for name in FILES {
            let file = lower.path().join("etc").join(name);
            std::fs::write(&file, b"lower\n").unwrap();
            let c = std::ffi::CString::new(file.as_os_str().as_encoded_bytes()).unwrap();
            // Every lower file carries an unrelated attribute the copy-up
            // must carry; `rmxattr` also carries the one removed below.
            let mut seeded: Vec<(&std::ffi::CStr, &[u8])> = vec![(c"user.prior", b"prior-\x80")];
            if name == "rmxattr" {
                seeded.push((c"user.keep", b"kept"));
            }
            for (attr, value) in seeded {
                // SAFETY: NUL-terminated path and name, and a live value.
                let set = unsafe {
                    carrick_portable::setxattr(
                        c.as_ptr(),
                        attr.as_ptr(),
                        value.as_ptr().cast(),
                        value.len(),
                        0,
                    )
                };
                assert_eq!(set, 0, "{}", std::io::Error::last_os_error());
            }
            let meta = std::fs::metadata(&file).unwrap();
            before.push((
                file.clone(),
                (meta.mode(), meta.mtime(), meta.mtime_nsec()),
                xattr_names(&file),
            ));
        }
        let mut vfs =
            RootFsVfs::with_rootfs(RootFs::from_immutable_host_dir(lower.path()).unwrap());
        vfs.set_overlay(Box::new(HostFsBackend::from_path(upper.path()).unwrap()));
        let (_fd, lower_st, _, source) = vfs.dentry_fast_open("/etc/mode", false).unwrap();
        assert_eq!(source, carrick_guest_mem::PrivateFileSource::ImmutableLower);
        let upper_stat = |path: &str| {
            let (_fd, st, _, source) = vfs.dentry_fast_open(path, false).unwrap();
            assert_eq!(
                source,
                carrick_guest_mem::PrivateFileSource::Mutable,
                "{path} was not copied up"
            );
            st
        };

        let path_before = vfs.dentry_stat("/etc/mode", true).unwrap();
        assert_eq!(path_before.ino, lower_st.ino);
        vfs.set_mode("/etc/mode", 0o600).unwrap();
        assert_eq!(
            vfs.dentry_stat("/etc/mode", true).unwrap().ino,
            lower_st.ino,
            "a path stat after the copy-up must keep the lower st_ino"
        );
        let st = upper_stat("/etc/mode");
        assert_eq!(st.ino, lower_st.ino);
        assert_eq!(st.mode & 0o7777, 0o600);

        vfs.set_owner(
            "/etc/owner",
            Some(carrick_abi::NsUid::new(0x8001_2345)),
            Some(carrick_abi::NsGid::new(0x4003_6789)),
        )
        .unwrap();
        let st = upper_stat("/etc/owner");
        assert_eq!(
            (st.uid, st.gid),
            (
                carrick_abi::NsUid::new(0x8001_2345),
                carrick_abi::NsGid::new(0x4003_6789)
            )
        );

        vfs.set_times("/etc/times", None, Some((1_100_000_000, 7)), false)
            .unwrap();
        assert_eq!(upper_stat("/etc/times").mtime, (1_100_000_000, 7));

        vfs.set_xattr("/etc/xattr", "user.fdmeta", b"v1", 0, true)
            .unwrap();
        upper_stat("/etc/xattr");
        assert_eq!(
            vfs.get_xattr("/etc/xattr", "user.fdmeta", true).unwrap(),
            b"v1"
        );

        // remove_xattr's dentry-cache fallback opens whatever the path
        // resolves to: without the copy-up that is the lower file itself.
        assert_eq!(vfs.remove_xattr("/etc/rmxattr", "user.keep", true), Ok(()));
        upper_stat("/etc/rmxattr");
        assert_eq!(
            vfs.get_xattr("/etc/rmxattr", "user.keep", true),
            Err(carrick_abi::LINUX_ENODATA)
        );
        // Each metadata-triggered copy-up carried the lower's unrelated
        // attribute onto the writable copy (#3963 review P0 6).
        for name in FILES {
            assert_eq!(
                vfs.get_xattr(&format!("/etc/{name}"), "user.prior", true)
                    .as_deref(),
                Ok(&b"prior-\x80"[..]),
                "/etc/{name}: copy-up dropped the lower's xattr"
            );
        }

        for (file, (mode, mtime, mtime_nsec), xattrs) in before {
            let meta = std::fs::metadata(&file).unwrap();
            assert_eq!(
                (meta.mode(), meta.mtime(), meta.mtime_nsec()),
                (mode, mtime, mtime_nsec),
                "{file:?}: the immutable lower's mode or mtime changed"
            );
            assert_eq!(
                xattr_names(&file),
                xattrs,
                "{file:?}: the lower's xattrs changed"
            );
            assert_eq!(std::fs::read(&file).unwrap(), b"lower\n");
        }
    }

    fn xattr_names(path: &std::path::Path) -> Vec<String> {
        let c = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
        let mut names = vec![0u8; 4096];
        // SAFETY: `c` is NUL-terminated; `names` is writable for its length.
        let len = unsafe {
            carrick_portable::llistxattr(c.as_ptr(), names.as_mut_ptr().cast(), names.len())
        };
        assert!(len >= 0);
        names.truncate(len as usize);
        names
            .split(|&b| b == 0)
            .filter(|n| !n.is_empty())
            .map(|n| String::from_utf8_lossy(n).into_owned())
            .collect()
    }

    #[test]
    fn origin_inode_dropped_on_unlink_rename_over_and_whiteout_recreate_new_ino() {
        let lower = tempfile::tempdir().unwrap();
        let upper = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(lower.path().join("etc")).unwrap();
        std::fs::write(lower.path().join("etc/a"), b"lower-a\n").unwrap();
        std::fs::write(lower.path().join("etc/b"), b"lower-b\n").unwrap();
        std::fs::write(lower.path().join("etc/c"), b"lower-c\n").unwrap();
        std::fs::write(lower.path().join("etc/d"), b"lower-d\n").unwrap();

        let mut vfs =
            RootFsVfs::with_rootfs(RootFs::from_immutable_host_dir(lower.path()).unwrap());
        vfs.set_overlay(Box::new(HostFsBackend::from_path(upper.path()).unwrap()));

        let lower_a = vfs.dentry_stat("/etc/a", false).unwrap();
        let lower_b = vfs.dentry_stat("/etc/b", false).unwrap();
        let lower_c = vfs.dentry_stat("/etc/c", false).unwrap();
        let lower_d = vfs.dentry_stat("/etc/d", false).unwrap();

        // 1. Rename lower file -> origin recorded; unlink -> origin dropped.
        vfs.rename_with_flags("/etc/a", "/etc/a.moved", false)
            .unwrap();
        assert_eq!(
            vfs.dentry_stat("/etc/a.moved", false).unwrap().ino,
            lower_a.ino
        );
        assert!(vfs.has_origin_inodes());
        vfs.unlink("/etc/a.moved").unwrap();
        assert!(vfs.dentry_stat("/etc/a.moved", false).is_err());
        assert!(
            !vfs.has_origin_inodes(),
            "unlink of last link must drop the origin-inode mapping"
        );

        // 2. Recreating over the whiteout (/etc/a) and over the unlinked upper
        //    name (/etc/a.moved, where host inode reuse may occur) must yield
        //    fresh guest inodes distinct from the deleted lower file's st_ino
        //    (`whiteout_recreate_new_ino`).
        let recreated_a = vfs
            .open_for_dispatch("/etc/a", true, false, true, true)
            .unwrap();
        if let OpenDispatchResult::HostFile { host_fd, .. } = recreated_a {
            unsafe { libc::close(host_fd) };
        } else {
            vfs.set_file_contents("/etc/a", Vec::new()).unwrap();
        }
        let after_a = vfs.dentry_stat("/etc/a", false).unwrap();
        assert_eq!(after_a.size, 0);
        assert_ne!(after_a.ino, lower_a.ino);

        vfs.set_file_contents("/etc/a.moved", b"recreated\n".to_vec())
            .unwrap();
        let after_a_moved = vfs.dentry_stat("/etc/a.moved", false).unwrap();
        assert_ne!(after_a_moved.ino, lower_a.ino);

        // 3. Rename-over drops the overwritten upper file's origin entry.
        vfs.rename_with_flags("/etc/b", "/etc/b.moved", false)
            .unwrap();
        let upper_b_id = vfs.path_inode_identity("/etc/b.moved").unwrap();
        assert_eq!(
            vfs.guest_ino_for_host(upper_b_id.dev, upper_b_id.ino),
            Some(lower_b.ino)
        );
        vfs.rename_with_flags("/etc/c", "/etc/b.moved", false)
            .unwrap();
        assert_eq!(
            vfs.dentry_stat("/etc/b.moved", false).unwrap().ino,
            lower_c.ino
        );
        assert_eq!(
            vfs.guest_ino_for_host(upper_b_id.dev, upper_b_id.ino),
            None,
            "rename-over must drop the replaced upper file's origin mapping"
        );

        // 4. Hard-linked copied-up file keeps its origin until the last link is unlinked.
        vfs.link("/etc/b.moved", "/etc/b.link").unwrap();
        vfs.unlink("/etc/b.moved").unwrap();
        assert_eq!(
            vfs.dentry_stat("/etc/b.link", false).unwrap().ino,
            lower_c.ino
        );
        vfs.unlink("/etc/b.link").unwrap();
        assert!(
            !vfs.has_origin_inodes(),
            "unlinking the final hard link must drop the origin mapping"
        );

        // 5. Renaming onto a whited-out lower path clears the whiteout.
        vfs.rename_with_flags("/etc/a.moved", "/etc/b", false)
            .unwrap();
        let renamed_over_wh = vfs.dentry_stat("/etc/b", false).unwrap();
        assert_eq!(renamed_over_wh.ino, after_a_moved.ino);

        // 6. Writable open shares the same copy-up owner: preserves st_ino,
        //    and unlink + recreate yields a new inode.
        match vfs
            .open_for_dispatch("/etc/d", false, false, false, true)
            .unwrap()
        {
            OpenDispatchResult::HostFile { host_fd, .. } => unsafe {
                libc::close(host_fd);
            },
            _ => panic!("expected HostFile on writable copy-up"),
        }
        assert_eq!(vfs.dentry_stat("/etc/d", false).unwrap().ino, lower_d.ino);
        assert!(vfs.has_origin_inodes());
        vfs.unlink("/etc/d").unwrap();
        assert!(!vfs.has_origin_inodes());
        vfs.set_file_contents("/etc/d", Vec::new()).unwrap();
        let recreated_d = vfs.dentry_stat("/etc/d", false).unwrap();
        assert_ne!(recreated_d.ino, lower_d.ino);
    }
}
