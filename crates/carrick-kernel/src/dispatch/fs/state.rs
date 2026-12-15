//! Filesystem and I/O state owned by the syscall dispatcher.

use super::super::*;
use crate::linux_abi::LinuxDnotifyMask;
use carrick_fatal::carrick_fatal;

pub(in crate::dispatch) type PreparedExecImageSlot =
    std::sync::Arc<parking_lot::Mutex<Option<crate::memory::AddressSpace>>>;
pub(in crate::dispatch) type PreparedExecImageCache =
    std::sync::Arc<parking_lot::Mutex<HashMap<String, PreparedExecImageSlot>>>;

#[derive(::core::fmt::Debug, ::core::clone::Clone)]
pub(in crate::dispatch) struct DnotifyRegistration {
    pub(in crate::dispatch) fd: i32,
    pub(in crate::dispatch) tid: crate::thread::ThreadId,
    pub(in crate::dispatch) path: String,
    pub(in crate::dispatch) mask: LinuxDnotifyMask,
}

#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::core::cmp::PartialOrd,
    ::core::cmp::Ord,
)]
pub struct LegacyAioContextId(u64);

impl LegacyAioContextId {
    pub(in crate::dispatch) fn from_guest(raw: u64) -> Option<Self> {
        if raw == 0 { None } else { Some(Self(raw)) }
    }

    pub(crate) fn allocated_from(raw: u64) -> Self {
        Self(raw)
    }

    pub(in crate::dispatch) fn get(self) -> u64 {
        self.0
    }
}

#[derive(::core::clone::Clone, ::core::fmt::Debug, ::core::default::Default)]
pub struct SplicePushback {
    chunks: VecDeque<SplicePushbackChunk>,
    len: usize,
}

#[derive(::core::clone::Clone, ::core::fmt::Debug)]
struct SplicePushbackChunk {
    bytes: Vec<u8>,
    offset: usize,
}

impl SplicePushback {
    pub(in crate::dispatch) fn len(&self) -> usize {
        self.len
    }

    pub(in crate::dispatch) fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub(in crate::dispatch) fn push_back_owned(&mut self, bytes: Vec<u8>) {
        self.push_owned(bytes, PushbackEnd::Back);
    }

    pub(in crate::dispatch) fn push_front(&mut self, bytes: &[u8]) {
        self.push_owned(bytes.to_vec(), PushbackEnd::Front);
    }

    pub(in crate::dispatch) fn take_vec(&mut self, count: usize) -> Vec<u8> {
        let Some(chunk) = self.chunks.front() else {
            return Vec::new();
        };
        let available = chunk.bytes.len().saturating_sub(chunk.offset);
        if chunk.offset == 0 && available == count {
            if let Some(chunk) = self.chunks.pop_front() {
                self.len -= count;
                return chunk.bytes;
            }
        }

        let mut out = Vec::with_capacity(count.min(self.len));
        self.take_into(count, &mut out);
        out
    }

    pub(in crate::dispatch) fn take_into(&mut self, count: usize, out: &mut Vec<u8>) {
        let mut remaining = count;
        while remaining > 0 {
            let Some(chunk) = self.chunks.front_mut() else {
                break;
            };
            let available = chunk.bytes.len().saturating_sub(chunk.offset);
            if available == 0 {
                self.chunks.pop_front();
                continue;
            }
            let take = remaining.min(available);
            out.extend_from_slice(&chunk.bytes[chunk.offset..chunk.offset + take]);
            chunk.offset += take;
            self.len -= take;
            remaining -= take;
            if chunk.offset == chunk.bytes.len() {
                self.chunks.pop_front();
            }
        }
    }

    #[cfg(test)]
    pub(in crate::dispatch) fn chunk_count_for_tests(&self) -> usize {
        self.chunks.len()
    }

    fn push_owned(&mut self, bytes: Vec<u8>, end: PushbackEnd) {
        if bytes.is_empty() {
            return;
        }
        let len = bytes.len();
        let chunk = SplicePushbackChunk { bytes, offset: 0 };
        self.len += len;
        match end {
            PushbackEnd::Front => self.chunks.push_front(chunk),
            PushbackEnd::Back => self.chunks.push_back(chunk),
        }
    }
}

enum PushbackEnd {
    Front,
    Back,
}

/// Owned filesystem-subsystem state. Split out of `SyscallDispatcher` so
/// the fs handlers borrow only the VFS state they touch instead of the
/// whole dispatcher. Field semantics are unchanged from the former loose
/// fields (`vfs_mounts`/`rootfs_vfs`).
pub(crate) struct FsState {
    pub host_io: std::sync::Arc<dyn crate::dispatch::HostIo>,
    /// Unified VFS mount table. Holds DevVfs at /dev, ProcVfs at
    /// /proc, SysVfs at /sys. The dispatcher consults it first; any
    /// path no mount claims (or that a mount returns ENOSYS for)
    /// falls through to the legacy code path, which reads the rootfs +
    /// overlay from [`Self::rootfs_vfs`].
    pub vfs_mounts: MountTableAlias,
    pub bind_cache_cohorts: std::sync::Arc<carrick_vfs::fs_resolve_cache::BindCacheCohorts>,

    /// The `/` mount: immutable OCI rootfs + writable overlay
    /// ([`FsBackend`]). Held as a typed field rather than mounted in
    /// `vfs_mounts` because the dispatcher's existing fs syscalls reach
    /// into the overlay/rootfs state through ~50 call sites today.
    pub rootfs_vfs: std::sync::Arc<carrick_vfs::RootFsVfs>,

    /// Live executable dentries keyed by exact backend object identity. Shared
    /// by forked dispatchers so a rename/unlink by one task updates every
    /// `/proc/<pid>/exe` holder of that object.
    pub(in crate::dispatch) executable_authorities:
        std::sync::Arc<super::super::executable_authority::ExecutableAuthorityRegistry>,

    /// Shared pseudo-terminal table, also cloned into the /dev (ptmx) and
    /// /dev/pts mounts. The ioctl (TIOCSPTLCK) and close (free-on-master-
    /// close) paths reach it through the dispatcher.
    pub(in crate::dispatch) pty_table: std::sync::Arc<parking_lot::Mutex<crate::vfs::PtyTable>>,

    /// Dispatch-layer inotify watch table, keyed by guest path. Populated by
    /// `inotify_add_watch`, drained by the fs handlers, which synthesize the
    /// precise `IN_OPEN`/`IN_ACCESS`/`IN_MODIFY`/`IN_CLOSE_*`/`IN_CREATE`/
    /// `IN_DELETE`/`IN_MOVED_*` events the coarse kqueue `NOTE_*` set cannot
    /// express for same-process operations. Empty (the common case) → the
    /// handlers' notify calls are a single `is_empty` read and return. Shared
    /// across guest fork because inherited inotify instances keep one watch
    /// set in Linux, and every HVPatch task mutates through one kernel graph.
    pub(crate) inotify_registry: crate::inotify::InotifyRegistry,

    /// Dispatch-layer fanotify mark table. Same seam as `inotify_registry`, but
    /// SHARED by `Arc` across guest fork rather than deep-copied: a fanotify
    /// mark lives on the inode and its group outlives any one fd, so a forked
    /// child must keep generating events into the group its parent reads even
    /// after the child closes its own inherited fd (LTP `fanotify12`). Empty in
    /// the common case → the fs hooks cost one uncontended read lock.
    pub(crate) fanotify_registry: crate::fanotify::FanotifyRegistry,

    /// Dnotify (`F_NOTIFY`) directory watches. Linux delivers `SIGIO` to the
    /// fd's async owner on matching directory changes. Carrick implements the
    /// same-process create/delete/rename cases exercised by LTP by piggybacking
    /// on the existing dispatch-layer mutation hooks.
    pub(in crate::dispatch) dnotify_registry: parking_lot::Mutex<Vec<DnotifyRegistration>>,
    pub(in crate::dispatch) dnotify_active: std::sync::atomic::AtomicBool,

    /// Fork-coherent cache of `resolve_at_path` results (guest AT_FDCWD
    /// absolute path -> canonical host-side path). Under `--fs host` a resolve
    /// re-walks the path on the host (one-to-many `openat`s); a syscall-bound
    /// loop on ONE stable path (LTP `tst_fuzzy_sync` `inotify_add_watch`) pays
    /// it every iteration. Validated against a `MAP_SHARED` generation bumped
    /// on structural fs mutations, so a sibling's mkdir/rename/unlink correctly
    /// invalidates it. See [`carrick_vfs::fs_resolve_cache`].
    pub(in crate::dispatch) resolve_cache: carrick_vfs::fs_resolve_cache::ResolveCache,

    /// Fully prepared, stack-independent HvPatch exec images keyed by real
    /// host-file identity and mutation timestamps. Shared by every in-process
    /// child: repeatedly starting the Go compiler must not re-read, re-parse,
    /// and re-patch the same ELF. Non-host-backed targets bypass this cache.
    pub(in crate::dispatch) hvpatch_exec_cache: PreparedExecImageCache,

    /// Classic POSIX record locks for backends that multiplex multiple Linux
    /// processes inside one host process. HVPatch task generations are the
    /// owners; host-process-backed lanes continue using the host fcntl table.
    pub(crate) classic_record_locks: std::sync::Arc<super::LogicalRecordLocks>,

    /// Linux-visible sparse extents for host files whose layout Carrick has
    /// created from an empty file. Darwin/APFS may allocate a much larger
    /// physical extent for a small write, so its SEEK_DATA/SEEK_HOLE answers
    /// cannot describe the sparse layout Linux callers created. Key by host
    /// object identity so dup/open/fork aliases observe one layout.
    pub(crate) host_sparse_extents: HostSparseExtentsRegistry,

    /// Counts of fd metadata calls on a held immutable-lower file that were
    /// refused with `EROFS` because the file's name no longer leads to it
    /// (#3963 interim). Shared across guest fork: one container, one count.
    pub(in crate::dispatch) held_lower_refusals: HeldLowerRefusals,
}

#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::hash::Hash,
    ::core::cmp::PartialEq,
)]
struct HostFileIdentity {
    device: u64,
    inode: u64,
}

#[derive(::core::clone::Clone, ::core::fmt::Debug)]
struct HostSparseExtents {
    len: u64,
    data: Vec<std::ops::Range<u64>>,
}

impl HostSparseExtents {
    const BLOCK: u64 = 4096;

    fn empty(len: u64) -> Self {
        Self {
            len,
            data: Vec::new(),
        }
    }

    fn truncate(&mut self, len: u64) {
        self.len = len;
        self.data.retain_mut(|range| {
            range.end = range.end.min(len);
            range.start < range.end
        });
    }

    fn record_write(&mut self, offset: u64, len: u64) {
        if len == 0 {
            return;
        }
        let start = offset / Self::BLOCK * Self::BLOCK;
        let end =
            offset.saturating_add(len).saturating_add(Self::BLOCK - 1) / Self::BLOCK * Self::BLOCK;
        self.len = self.len.max(offset.saturating_add(len));
        let mut merged = start..end.min(self.len);
        let mut out = Vec::with_capacity(self.data.len() + 1);
        for range in self.data.drain(..) {
            if range.end < merged.start {
                out.push(range);
            } else if merged.end < range.start {
                out.push(merged);
                merged = range;
            } else {
                merged.start = merged.start.min(range.start);
                merged.end = merged.end.max(range.end);
            }
        }
        out.push(merged);
        self.data = out;
    }

    fn seek(&self, offset: u64, data: bool) -> Option<u64> {
        if offset >= self.len {
            return None;
        }
        for range in &self.data {
            if offset < range.start {
                return if data {
                    Some(range.start)
                } else {
                    Some(offset)
                };
            }
            if offset < range.end {
                return if data {
                    Some(offset)
                } else {
                    Some(range.end.min(self.len))
                };
            }
        }
        if data { None } else { Some(offset) }
    }
}

fn host_file_identity(fd: i32) -> Option<HostFileIdentity> {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    if unsafe { libc::fstat(fd, stat.as_mut_ptr()) } != 0 {
        return None;
    }
    let stat = unsafe { stat.assume_init() };
    Some(HostFileIdentity {
        device: stat.st_dev as u64,
        inode: stat.st_ino,
    })
}

/// Who holds one alias of a container's mount-routing table. Every alias is
/// minted with its kind, so a retirement that finds survivors names them
/// instead of reporting a bare reference count (#2799).
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub enum MountOwnerKind {
    /// The dispatcher that built the table.
    Dispatcher,
    /// A dispatcher forked from it ([`FsState::fork_clone`]).
    DispatcherFork,
    /// An exec filesystem capability (`SyscallDispatcher::exec_filesystem`),
    /// and so every `ExecFiles` and native exec capability cloned from it.
    ExecCapability,
    /// The archive control endpoint.
    Archive,
    /// The CPL0 boot launch's admitted resources.
    BootLaunch,
    /// The terminal [`MountRetirement`] token.
    Retirement,
}

impl MountOwnerKind {
    const COUNT: usize = 6;

    const fn index(self) -> usize {
        self as usize
    }
}

/// Live mount-table aliases by owner kind, read at one instant per kind.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::default::Default,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub struct MountOwnerCensus {
    pub dispatchers: usize,
    pub dispatcher_forks: usize,
    pub exec_capabilities: usize,
    pub archives: usize,
    pub boot_launches: usize,
    pub retirements: usize,
}

impl MountOwnerCensus {
    pub const fn total(&self) -> usize {
        self.dispatchers
            + self.dispatcher_forks
            + self.exec_capabilities
            + self.archives
            + self.boot_launches
            + self.retirements
    }
}

impl std::fmt::Display for MountOwnerCensus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self {
            dispatchers,
            dispatcher_forks,
            exec_capabilities,
            archives,
            boot_launches,
            retirements,
        } = *self;
        ::core::write!(
            f,
            "dispatcher={dispatchers} fork={dispatcher_forks} exec={exec_capabilities} archive={archives} boot={boot_launches} retirement={retirements}"
        )
    }
}

struct MountTableShared {
    mounts: carrick_vfs::VfsMounts,
    owners: [std::sync::atomic::AtomicUsize; MountOwnerKind::COUNT],
}

/// One counted, typed alias of a container's mount-routing table. The table
/// is reachable only through an alias, and an alias exists only with a
/// [`MountOwnerKind`], so the owner census and the `Arc` count describe the
/// same set. Lookups deref straight to the table: the lock-free read path is
/// unchanged.
pub struct MountTableAlias {
    shared: std::sync::Arc<MountTableShared>,
    kind: MountOwnerKind,
}

impl MountTableAlias {
    /// The building dispatcher's alias of a new table.
    pub(crate) fn new(mounts: carrick_vfs::VfsMounts) -> Self {
        let shared = std::sync::Arc::new(MountTableShared {
            mounts,
            owners: Default::default(),
        });
        Self::register(shared, MountOwnerKind::Dispatcher)
    }

    fn register(shared: std::sync::Arc<MountTableShared>, kind: MountOwnerKind) -> Self {
        shared.owners[kind.index()].fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        Self { shared, kind }
    }

    /// Mint another alias of the same table for an owner of `kind`.
    pub(crate) fn alias(&self, kind: MountOwnerKind) -> Self {
        Self::register(std::sync::Arc::clone(&self.shared), kind)
    }

    pub fn kind(&self) -> MountOwnerKind {
        self.kind
    }

    /// Every live alias of this table, this one included.
    pub fn owners(&self) -> usize {
        std::sync::Arc::strong_count(&self.shared)
    }

    pub fn census(&self) -> MountOwnerCensus {
        let read = |kind: MountOwnerKind| {
            self.shared.owners[kind.index()].load(std::sync::atomic::Ordering::Acquire)
        };
        MountOwnerCensus {
            dispatchers: read(MountOwnerKind::Dispatcher),
            dispatcher_forks: read(MountOwnerKind::DispatcherFork),
            exec_capabilities: read(MountOwnerKind::ExecCapability),
            archives: read(MountOwnerKind::Archive),
            boot_launches: read(MountOwnerKind::BootLaunch),
            retirements: read(MountOwnerKind::Retirement),
        }
    }

    /// True when both aliases name the same table.
    pub fn same_table(&self, other: &Self) -> bool {
        std::sync::Arc::ptr_eq(&self.shared, &other.shared)
    }

    /// The table itself, only while this is its sole alias.
    pub(crate) fn get_mut(&mut self) -> Option<&mut carrick_vfs::VfsMounts> {
        std::sync::Arc::get_mut(&mut self.shared).map(|shared| &mut shared.mounts)
    }
}

impl std::ops::Deref for MountTableAlias {
    type Target = carrick_vfs::VfsMounts;

    fn deref(&self) -> &Self::Target {
        &self.shared.mounts
    }
}

/// A clone is another owner of the same kind (an `ExecFiles` cloned per exec).
impl Clone for MountTableAlias {
    fn clone(&self) -> Self {
        self.alias(self.kind)
    }
}

impl Drop for MountTableAlias {
    fn drop(&mut self) {
        self.shared.owners[self.kind.index()].fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

/// Exclusive terminal ownership of one container's immutable mount-routing
/// table. Capturing this token seals mount configuration: every dispatcher
/// fork, exec capability and archive endpoint keeps a [`MountTableAlias`]
/// while it can still perform a lookup, and retirement succeeds only after
/// all of those aliases have been joined and dropped. This preserves the
/// lock-free `entries` read path.
pub struct MountRetirement {
    container: crate::kernel::ContainerId,
    mounts: Option<MountTableAlias>,
    prepared: bool,
}

#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
    ::thiserror::Error,
)]
pub enum MountRetirementError {
    #[error("mount retirement belongs to container {actual:?}, not {expected:?}")]
    WrongContainer {
        expected: crate::kernel::ContainerId,
        actual: crate::kernel::ContainerId,
    },
    #[error("container {container:?} still has {owners} live mount-table owners ({census})")]
    LiveOwners {
        container: crate::kernel::ContainerId,
        owners: usize,
        /// The survivors by kind, the retirement token included.
        census: MountOwnerCensus,
    },
    #[error("container mount table was already retired")]
    AlreadyRetired,
}

impl MountRetirement {
    pub(crate) fn new(container: crate::kernel::ContainerId, mounts: &MountTableAlias) -> Self {
        Self {
            container,
            mounts: Some(mounts.alias(MountOwnerKind::Retirement)),
            prepared: false,
        }
    }

    pub fn mount_count(&self) -> usize {
        self.mounts.as_ref().map_or(0, |mounts| mounts.len())
    }

    /// Prove that the run loop, every forked dispatcher and archive control
    /// endpoint have relinquished this exact table. Once this succeeds no
    /// actor remains that could create a new `Arc` alias.
    pub fn prepare(&mut self) -> Result<(), MountRetirementError> {
        let mounts = self
            .mounts
            .as_ref()
            .ok_or(MountRetirementError::AlreadyRetired)?;
        let owners = mounts.owners();
        if owners != 1 {
            return Err(MountRetirementError::LiveOwners {
                container: self.container,
                owners,
                census: mounts.census(),
            });
        }
        self.prepared = true;
        Ok(())
    }

    pub fn prepare_for(
        &mut self,
        container: crate::kernel::ContainerId,
    ) -> Result<(), MountRetirementError> {
        if self.container != container {
            return Err(MountRetirementError::WrongContainer {
                expected: container,
                actual: self.container,
            });
        }
        self.prepare()
    }

    /// Drain and drop every mount before the teardown receipt is returned.
    /// `prepare` made the sole-alias invariant stable; failure here means an
    /// impossible post-quiesce ownership change, so continuing would fabricate
    /// cleanup evidence.
    pub fn clear(&mut self) -> usize {
        if !self.prepared {
            carrick_fatal!(
                "dispatch::mount_retirement",
                "mount destruction requested without first proving sole ownership"
            );
        }
        let mut alias = self.mounts.take().unwrap_or_else(|| {
            carrick_fatal!(
                "dispatch::mount_retirement",
                "prepared mount-retirement token lost its mount table before destruction"
            );
        });
        let (owners, census) = (alias.owners(), alias.census());
        let Some(mounts) = alias.get_mut() else {
            carrick_fatal!(
                "dispatch::mount_retirement",
                "a new mount-table owner appeared after sole ownership was proven: strong={owners} ({census})"
            );
        };
        let count = mounts.clear_all();
        self.prepared = false;
        count
    }
}

/// Where a guest's bare fd 1/2 bytes go for the whole run. Chosen at
/// `Runtime::prepare`, sealed at boot, inherited by every logical child.
pub enum StdioSink {
    /// Buffer into `RunResult::{stdout,stderr}`; nothing reaches the host fds.
    Captured,
    /// Write through to the carrier's own host fds 1/2 — `docker run` shape,
    /// the CLI default (`StdioMode::Inherit`).
    Inherit,
    /// The caller's writers. Each guest write(2)/writev(2) to fd 1/2 runs the
    /// matching writer on the guest's own vCPU thread under a mutex: a writer
    /// that blocks blocks THAT guest write (and any sibling writing the same
    /// stream), exactly as a full pipe would. Writer errors come back to the
    /// guest as the host errno translated to Linux (EPIPE stays EPIPE).
    Piped {
        stdout: PipedOutput,
        stderr: PipedOutput,
    },
}

/// The readiness source for one caller-owned output stream. The descriptor is
/// retained with the writer, so a readiness wait cannot outlive its source.
pub struct PipedOutput {
    writer: Mutex<Box<dyn std::io::Write + Send>>,
    readiness: PipedReadiness,
}

enum PipedReadiness {
    Memory,
    Host {
        handle: carrick_el1_abi::HostBoundFd,
        _owner: std::os::fd::OwnedFd,
    },
    Inherited(carrick_el1_abi::HostBoundFd),
}

/// Readiness of a stdio route, with the carrier descriptor domain kept typed.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
)]
pub enum StdioReadiness {
    AlwaysWritable,
    Host(carrick_el1_abi::HostBoundFd),
}

impl PipedOutput {
    pub fn memory(writer: Box<dyn std::io::Write + Send>) -> Self {
        Self {
            writer: Mutex::new(writer),
            readiness: PipedReadiness::Memory,
        }
    }

    pub fn host<W: std::io::Write + std::os::fd::AsFd + Send + 'static>(
        writer: W,
    ) -> std::io::Result<Self> {
        use std::os::fd::AsRawFd;
        let readiness = writer.as_fd().try_clone_to_owned()?;
        let handle = carrick_el1_abi::HostBoundFd::new(readiness.as_raw_fd())
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
        Ok(Self {
            writer: Mutex::new(Box::new(writer)),
            readiness: PipedReadiness::Host {
                handle,
                _owner: readiness,
            },
        })
    }

    pub fn inherited(
        writer: Box<dyn std::io::Write + Send>,
        fd: carrick_el1_abi::HostBoundFd,
    ) -> Self {
        Self {
            writer: Mutex::new(writer),
            readiness: PipedReadiness::Inherited(fd),
        }
    }

    fn readiness(&self) -> StdioReadiness {
        match &self.readiness {
            PipedReadiness::Memory => StdioReadiness::AlwaysWritable,
            PipedReadiness::Host { handle, .. } => StdioReadiness::Host(*handle),
            PipedReadiness::Inherited(fd) => StdioReadiness::Host(*fd),
        }
    }

    pub fn write_all(&self, bytes: &[u8]) -> std::io::Result<()> {
        std::io::Write::write_all(&mut *self.writer.lock(), bytes)
    }
}

/// Shared writer for one piped stream: the same `Arc` is cloned into every
/// logical child so the whole process tree drains into one caller writer.
pub(in crate::dispatch) type SharedWriter = Arc<PipedOutput>;

/// The dispatcher-side form of [`StdioSink`]: cheap to clone (only `Arc`s), so
/// a write reads the route once and drops the lock BEFORE the possibly
/// blocking host/caller write.
/// One writer lock per inherited host stdio stream (fd 1, fd 2), shared by
/// every logical child of the run: it keeps one guest write contiguous on
/// the host fd across partial writes, as a Linux tty write is (#4034).
#[derive(::core::default::Default)]
pub(in crate::dispatch) struct InheritedStreams([Mutex<()>; 2]);

impl InheritedStreams {
    /// Hold the writer lock of inherited stream `fd` (1 or 2).
    pub(in crate::dispatch) fn lock_stream(&self, fd: i32) -> parking_lot::MutexGuard<'_, ()> {
        self.0[usize::from(fd == 2)].lock()
    }
}

/// The run's inherited stream locks.
pub(in crate::dispatch) type InheritedWriters = Arc<InheritedStreams>;

#[derive(::core::clone::Clone)]
pub(in crate::dispatch) enum StdioRoute {
    Captured,
    Inherit(InheritedWriters),
    Piped {
        stdout: SharedWriter,
        stderr: SharedWriter,
    },
}

impl From<StdioSink> for StdioRoute {
    fn from(sink: StdioSink) -> Self {
        match sink {
            StdioSink::Captured => StdioRoute::Captured,
            StdioSink::Inherit => StdioRoute::Inherit(InheritedWriters::default()),
            StdioSink::Piped { stdout, stderr } => StdioRoute::Piped {
                stdout: Arc::new(stdout),
                stderr: Arc::new(stderr),
            },
        }
    }
}

/// Process-local output transport. Linux fd-table authority lives exclusively
/// in the captured Kernel [`crate::kernel::FileTable`].
pub(in crate::dispatch) struct RuntimeIo {
    pub stdout: Arc<Mutex<Vec<u8>>>,
    pub stderr: Arc<Mutex<Vec<u8>>>,
    /// Where bare fd 1/2 writes go. `Captured` (the default) appends to
    /// `stdout`/`stderr` above.
    route: Mutex<StdioRoute>,
    /// Whether the dispatch in progress hands its host sink write back to
    /// the carrier (#4034). Armed and taken within one `&mut` dispatch.
    deferral: Mutex<StdioDeferral>,
    /// Readiness source identity for native blocking reads on implicit host stdin.
    stdin_readiness_token: Arc<crate::host_readiness::HostReadinessToken>,
    /// Hermetic pipe override for unit tests exercising implicit host stdin
    /// readiness without mutating the test runner's real fd 0.
    #[cfg(test)]
    stdin_host_fd_override: Mutex<Option<Arc<std::os::fd::OwnedFd>>>,
}

/// One dispatch's stdio sink deferral (#4034).
pub(in crate::dispatch) enum StdioDeferral {
    /// Sink writes run in place.
    Off,
    /// The carrier will run this dispatch's sink write after its guards drop.
    Armed,
    /// The dispatch prepared its one sink write.
    Prepared(super::StdioSinkWork),
}

impl RuntimeIo {
    pub(in crate::dispatch) fn new() -> Self {
        Self {
            stdout: Arc::new(Mutex::new(Vec::new())),
            stderr: Arc::new(Mutex::new(Vec::new())),
            route: Mutex::new(StdioRoute::Captured),
            deferral: Mutex::new(StdioDeferral::Off),
            stdin_readiness_token: Arc::new(crate::host_readiness::HostReadinessToken::new()),
            #[cfg(test)]
            stdin_host_fd_override: Mutex::new(None),
        }
    }

    /// Arm the dispatch about to run to hand its host sink write back.
    pub(in crate::dispatch) fn arm_sink_deferral(&self) {
        *self.deferral.lock() = StdioDeferral::Armed;
    }

    /// Disarm deferral; the sink write the dispatch prepared, if any.
    pub(in crate::dispatch) fn take_sink_deferral(&self) -> Option<super::StdioSinkWork> {
        match ::core::mem::replace(&mut *self.deferral.lock(), StdioDeferral::Off) {
            StdioDeferral::Prepared(work) => Some(work),
            StdioDeferral::Off | StdioDeferral::Armed => None,
        }
    }

    /// Hand `work` to an armed carrier, or run it in place. A handed write
    /// answers its full length; the carrier replaces that with the sink's
    /// own result before the guest sees it.
    pub(in crate::dispatch) fn defer_or_write(
        &self,
        work: super::StdioSinkWork,
    ) -> DispatchOutcome {
        let mut deferral = self.deferral.lock();
        match &*deferral {
            StdioDeferral::Armed => {
                let len = work.bytes.len();
                *deferral = StdioDeferral::Prepared(work);
                DispatchOutcome::returned_len_or_errno(len)
            }
            StdioDeferral::Off => {
                drop(deferral);
                work.sink.write(&work.bytes)
            }
            // One scalar write prepares one sink write; a second would
            // reorder the stream, so it is refused rather than run first.
            StdioDeferral::Prepared(_) => {
                tracing::error!("a dispatch prepared a second deferred stdio write");
                DispatchOutcome::errno(carrick_abi::LINUX_EIO)
            }
        }
    }

    pub(in crate::dispatch) fn set_sink(&self, sink: StdioSink) {
        *self.route.lock() = StdioRoute::from(sink);
    }

    /// A snapshot of the route; the lock is released before the caller writes.
    pub(in crate::dispatch) fn route(&self) -> StdioRoute {
        self.route.lock().clone()
    }

    /// Whether fd 1/2 are the carrier's real host fds (the only mode in which
    /// a guest `F_SETFL` on stdio must reach the host descriptor).
    pub(in crate::dispatch) fn inherits_host_stdio(&self) -> bool {
        ::std::matches!(*self.route.lock(), StdioRoute::Inherit(_))
    }

    pub(in crate::dispatch) fn stdio_readiness(&self, fd: i32) -> Option<StdioReadiness> {
        match fd {
            0 => {
                #[cfg(test)]
                if let Some(override_fd) = self.stdin_host_fd_override.lock().as_ref() {
                    use std::os::fd::AsRawFd as _;
                    return carrick_el1_abi::HostBoundFd::new(override_fd.as_raw_fd())
                        .map(StdioReadiness::Host);
                }
                carrick_el1_abi::HostBoundFd::new(0).map(StdioReadiness::Host)
            }
            1 | 2 => match self.route() {
                StdioRoute::Captured => Some(StdioReadiness::AlwaysWritable),
                StdioRoute::Inherit(_) => {
                    carrick_el1_abi::HostBoundFd::new(fd).map(StdioReadiness::Host)
                }
                StdioRoute::Piped { stdout, stderr } => {
                    Some(if fd == 1 { stdout } else { stderr }.readiness())
                }
            },
            _ => None,
        }
    }

    pub(in crate::dispatch) fn stdin_readiness_source(
        &self,
    ) -> crate::host_readiness::HostReadinessSource {
        self.stdin_readiness_token.source()
    }

    #[cfg(test)]
    pub(in crate::dispatch) fn set_stdin_host_fd_for_test(&self, fd: std::os::fd::OwnedFd) {
        *self.stdin_host_fd_override.lock() = Some(Arc::new(fd));
    }

    pub(in crate::dispatch) fn fork_clone(&self) -> Self {
        Self {
            // A guest fork's children write into the same output buffers as their
            // parent, streaming each write into the shared destination as it happens.
            stdout: Arc::clone(&self.stdout),
            stderr: Arc::clone(&self.stderr),
            // Same route object: a piped tree shares ONE caller writer.
            route: Mutex::new(self.route()),
            deferral: Mutex::new(StdioDeferral::Off),
            stdin_readiness_token: Arc::clone(&self.stdin_readiness_token),
            #[cfg(test)]
            stdin_host_fd_override: Mutex::new(self.stdin_host_fd_override.lock().clone()),
        }
    }
}

#[cfg(test)]
mod forked_descendants_capture_tests {
    use super::*;

    #[test]
    fn forked_descendants_share_one_capture_sink() {
        let root = RuntimeIo::new();
        let child = root.fork_clone();
        child.stdout.lock().extend_from_slice(b"child");
        child.stderr.lock().extend_from_slice(b"error");
        assert_eq!(&*root.stdout.lock(), b"child");
        assert_eq!(&*root.stderr.lock(), b"error");
    }
}

#[cfg(test)]
pub(super) fn flush_host_fd(host_fd: HostFdRef) -> Result<(), carrick_abi::LinuxErrno> {
    crate::dispatch::HostIo::flush(
        &crate::dispatch::SystemHostIo,
        std::os::fd::AsFd::as_fd(&host_fd),
    )
}

#[cfg(target_os = "macos")]
#[derive(::core::fmt::Debug, ::core::clone::Clone, ::core::marker::Copy)]
pub(super) struct HostFileCopyInfo {
    pub(super) host_fd: i32,
    pub(super) size: u64,
    pub(super) writable: bool,
}

pub(in crate::dispatch) fn host_fd_offset(host_fd: crate::dispatch::HostFd) -> Option<u64> {
    let offset = unsafe { libc::lseek(host_fd.get(), 0, libc::SEEK_CUR) };
    if offset < 0 {
        return None;
    }
    Some(offset as u64)
}

#[cfg(target_os = "macos")]
pub(super) fn set_host_fd_offset(host_fd: crate::dispatch::HostFd, offset: u64) -> bool {
    let Ok(offset) = libc::off_t::try_from(offset) else {
        return false;
    };
    (unsafe { libc::lseek(host_fd.get(), offset, libc::SEEK_SET) }) >= 0
}

impl FsState {
    pub(in crate::dispatch) fn vfs_mounts_mut(&mut self) -> &mut carrick_vfs::VfsMounts {
        let (strong, census) = (self.vfs_mounts.owners(), self.vfs_mounts.census());
        let Some(mounts) = self.vfs_mounts.get_mut() else {
            carrick_fatal!(
                "dispatch::fs_mounts",
                "VFS mounts cannot be reconfigured after guest fork: strong={strong} ({census})"
            );
        };
        mounts
    }

    pub(in crate::dispatch) fn try_rootfs_vfs_mut(
        &mut self,
    ) -> Result<&mut carrick_vfs::RootFsVfs, crate::run_result::RuntimeError> {
        let strong = std::sync::Arc::strong_count(&self.rootfs_vfs);
        let Some(rootfs) = std::sync::Arc::get_mut(&mut self.rootfs_vfs) else {
            return Err(crate::run_result::RuntimeError::Configuration(format!(
                "rootfs cannot be reconfigured after guest fork: strong={strong}"
            )));
        };
        Ok(rootfs)
    }

    #[allow(clippy::expect_used)]
    pub(in crate::dispatch) fn rootfs_vfs_mut(&mut self) -> &mut carrick_vfs::RootFsVfs {
        self.try_rootfs_vfs_mut()
            .expect("rootfs cannot be reconfigured after guest fork")
    }

    pub(crate) fn new_with_host_resolver(
        snapshot: Option<&carrick_vfs::HostResolverSnapshot>,
        net_ns: Option<std::sync::Arc<crate::kernel::NetNs>>,
    ) -> Self {
        let pty_table = std::sync::Arc::new(parking_lot::Mutex::new(crate::vfs::PtyTable::new()));
        let rootfs_vfs = std::sync::Arc::new(carrick_vfs::RootFsVfs::new());
        let coherence = std::sync::Arc::clone(&rootfs_vfs.dentry_cache.coherence);
        Self {
            host_io: std::sync::Arc::new(crate::dispatch::SystemHostIo),
            bind_cache_cohorts: std::sync::Arc::default(),
            vfs_mounts: MountTableAlias::new({
                let mut m = carrick_vfs::VfsMounts::new();
                m.mount(
                    "/dev",
                    Box::new(crate::vfs::DevVfs::new(std::sync::Arc::clone(&pty_table))),
                );
                m.mount(
                    "/dev/pts",
                    Box::new(crate::vfs::DevptsVfs::new(std::sync::Arc::clone(
                        &pty_table,
                    ))),
                );
                m.mount("/proc", Box::new(crate::vfs::ProcVfs::new()));
                let sys_vfs = match net_ns {
                    Some(net_ns) => crate::vfs::SysVfs::in_namespace(net_ns),
                    None => crate::vfs::SysVfs::new(),
                };
                m.mount("/sys", Box::new(sys_vfs));
                // Inject a working /etc/resolv.conf synthesized from the macOS
                // host DNS config (the `--net host` / docker contract), so the
                // guest resolver gets real nameservers instead of ENOENT →
                // `[::1]:53` fallback. A single-file mount, so it shadows only
                // this exact path; the rest of /etc comes from the rootfs.
                m.mount(
                    "/etc/resolv.conf",
                    Box::new(
                        snapshot.map_or_else(carrick_vfs::ResolvConfVfs::new, |snapshot| {
                            carrick_vfs::ResolvConfVfs::from_host_snapshot(snapshot)
                        }),
                    ),
                );
                // /etc/services from the macOS host (format-identical to Linux),
                // so the guest's getservbyname/port lookups work under --fs host
                // (the scratch has no /etc/services). Single-file mount.
                m.mount(
                    "/etc/services",
                    Box::new(carrick_vfs::EtcServicesVfs::new()),
                );
                // POSIX shared-memory: Linux apps (and LTP's `tst_test` —
                // ~10 SIGNALS-area tests TBROKed without it) expect /dev/shm
                // to be a writable tmpfs-style directory where MAP_SHARED
                // files live. Bind-mount a per-process host directory under
                // <tempdir>/carrick-shm-<pid>/ so the kernel-backed file is a
                // real host file (which the existing mmap MAP_SHARED alias
                // machinery already handles fork-coherently). The
                // longest-prefix-wins mount table takes precedence over the
                // /dev DevVfs mount for /dev/shm/*.
                //
                // Use the host's TEMP DIR (`std::env::temp_dir()`) rather than a
                // hardcoded macOS path: `/private/tmp` is the real path `/tmp`
                // resolves to on macOS, but it does not exist on Linux (and an
                // unprivileged user cannot create `/private`), so the old
                // hardcoded path left the backing dir absent on the KVM/Linux
                // host — `/dev/shm` then `lookup`ed to a missing host dir and
                // the guest saw ENOENT ("No such file or directory"). The temp
                // dir resolves to `/var/folders/...` (macOS), `/tmp` (Linux),
                // honoring `$TMPDIR`, so this is portable across HVF and KVM.
                let shm_host =
                    ::std::env::temp_dir().join(format!("carrick-shm-{}", std::process::id()));
                let _ = std::fs::create_dir_all(&shm_host);
                // POSIX `/dev/shm` is a `rwxrwxrwt` (sticky, world-writable)
                // tmpfs — `shm_open(3)`/`sem_open(3)` create world-accessible
                // nodes there. Stamp the standard 0o1777 so the mount point
                // itself reports drwxrwxrwt (the BindVfs `lookup` reflects the
                // host dir's real mode) and so multi-process SHM works.
                use std::os::unix::fs::PermissionsExt as _;
                let _ =
                    std::fs::set_permissions(&shm_host, std::fs::Permissions::from_mode(0o1777));
                let mut shm = carrick_vfs::BindVfs::new("/dev/shm", shm_host, false);
                carrick_vfs::Vfs::set_cache_coherence(&mut shm, std::sync::Arc::clone(&coherence));
                m.mount("/dev/shm", Box::new(shm));
                m
            }),
            rootfs_vfs,
            executable_authorities: std::sync::Arc::new(
                super::super::executable_authority::ExecutableAuthorityRegistry::default(),
            ),
            pty_table,
            inotify_registry: crate::inotify::InotifyRegistry::default(),
            fanotify_registry: crate::fanotify::FanotifyRegistry::default(),
            dnotify_registry: parking_lot::Mutex::new(Vec::new()),
            dnotify_active: std::sync::atomic::AtomicBool::new(false),
            resolve_cache: carrick_vfs::fs_resolve_cache::ResolveCache::new(coherence),
            hvpatch_exec_cache: std::sync::Arc::new(parking_lot::Mutex::new(HashMap::new())),
            classic_record_locks: std::sync::Arc::new(super::LogicalRecordLocks::default()),
            host_sparse_extents: HostSparseExtentsRegistry::new(),
            held_lower_refusals: HeldLowerRefusals::default(),
        }
    }

    pub(in crate::dispatch) fn fork_clone(&self) -> Self {
        Self {
            host_io: std::sync::Arc::clone(&self.host_io),
            bind_cache_cohorts: std::sync::Arc::clone(&self.bind_cache_cohorts),
            vfs_mounts: self.vfs_mounts.alias(MountOwnerKind::DispatcherFork),
            rootfs_vfs: std::sync::Arc::clone(&self.rootfs_vfs),
            executable_authorities: std::sync::Arc::clone(&self.executable_authorities),
            pty_table: std::sync::Arc::clone(&self.pty_table),
            // Arc-backed clone: inherited inotify instances keep one watch set,
            // so later add/remove operations are coherent across guest fork.
            inotify_registry: self.inotify_registry.clone(),
            // Arc clone: the SAME table, not a copy. See the field docs.
            fanotify_registry: self.fanotify_registry.clone(),
            dnotify_registry: parking_lot::Mutex::new(self.dnotify_registry.lock().clone()),
            dnotify_active: std::sync::atomic::AtomicBool::new(
                self.dnotify_active
                    .load(std::sync::atomic::Ordering::Relaxed),
            ),
            resolve_cache: carrick_vfs::fs_resolve_cache::ResolveCache::new(std::sync::Arc::clone(
                &self.rootfs_vfs.dentry_cache.coherence,
            )),
            hvpatch_exec_cache: std::sync::Arc::clone(&self.hvpatch_exec_cache),
            classic_record_locks: std::sync::Arc::clone(&self.classic_record_locks),
            host_sparse_extents: self.host_sparse_extents.clone(),
            held_lower_refusals: self.held_lower_refusals.clone(),
        }
    }

    #[allow(dead_code)]
    #[inline]
    pub(in crate::dispatch) fn has_host_sparse_extents(&self) -> bool {
        self.host_sparse_extents.has_host_sparse_extents()
    }

    pub(crate) fn reset_host_sparse_extents_for_inode(
        &self,
        inode: carrick_vfs::vfs::InodeIdentity,
        len: u64,
    ) {
        self.host_sparse_extents
            .reset_host_sparse_extents_for_inode(inode, len);
    }

    pub(crate) fn truncate_host_sparse_extents(&self, fd: i32, len: u64) {
        self.host_sparse_extents
            .truncate_host_sparse_extents(fd, len);
    }

    pub(crate) fn record_host_sparse_write(&self, fd: &HostFdRef, offset: u64, len: usize) {
        self.host_sparse_extents
            .record_host_sparse_write(fd, offset, len);
    }

    pub(crate) fn seek_host_sparse_extents(
        &self,
        fd: i32,
        offset: u64,
        data: bool,
    ) -> Option<Option<u64>> {
        self.host_sparse_extents
            .seek_host_sparse_extents(fd, offset, data)
    }

    pub(crate) fn host_sparse_extents_registry(&self) -> &HostSparseExtentsRegistry {
        &self.host_sparse_extents
    }
}

/// Why an fd metadata call (`fchmod`, `fchown`, `futimens`, `fsetxattr`,
/// `fremovexattr`) on a description holding an immutable-lower file was
/// refused with `EROFS` (#3963).
///
/// Linux overlayfs copies such a file up even after its name is gone or
/// names another file. Carrick copies up by name, so when the name no longer
/// leads to the held file it refuses rather than write the shared image-layer
/// cache or the replacement. This is a named, counted divergence; anonymous
/// (`O_TMPFILE`-style) copy-up of the held file retires it (#3992).
#[derive(::core::clone::Clone, ::core::marker::Copy, ::core::fmt::Debug)]
pub(in crate::dispatch) enum HeldLowerRefusal {
    /// The held file's name is gone (unlinked): there is nothing to copy up.
    NameGone,
    /// The name's copy-up did not open on the writable layer.
    NotWritable,
    /// The name's copy is not the held file (renamed over, or unlinked and
    /// replaced), or its identity could not be read.
    NameReplaced,
}

impl HeldLowerRefusal {
    const COUNT: usize = 3;

    fn index(self) -> usize {
        match self {
            Self::NameGone => 0,
            Self::NotWritable => 1,
            Self::NameReplaced => 2,
        }
    }

    pub(in crate::dispatch) fn name(self) -> &'static str {
        match self {
            Self::NameGone => "held_lower_name_gone",
            Self::NotWritable => "held_lower_not_writable",
            Self::NameReplaced => "held_lower_name_replaced",
        }
    }
}

/// Per-reason counts of [`HeldLowerRefusal`]s, shared by every dispatcher
/// of one container.
#[derive(::core::clone::Clone, ::core::default::Default, ::core::fmt::Debug)]
pub(in crate::dispatch) struct HeldLowerRefusals {
    counts: std::sync::Arc<[std::sync::atomic::AtomicU64; HeldLowerRefusal::COUNT]>,
}

impl HeldLowerRefusals {
    /// Count `reason` and report it to the `carrick::copy_up` diagnostics
    /// target; the caller answers the guest's `EROFS`.
    pub(in crate::dispatch) fn record(&self, reason: HeldLowerRefusal, path: &str) {
        let count =
            self.counts[reason.index()].fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
        tracing::warn!(
            target: "carrick::copy_up",
            reason = reason.name(),
            path,
            count,
            "fd metadata on a held immutable-lower file refused with EROFS: its name no longer leads to it (#3963)"
        );
    }

    /// How many calls were refused for `reason` (the running total each
    /// `carrick::copy_up` report also carries).
    #[cfg(test)]
    pub(in crate::dispatch) fn count(&self, reason: HeldLowerRefusal) -> u64 {
        self.counts[reason.index()].load(std::sync::atomic::Ordering::Relaxed)
    }
}

#[derive(::core::clone::Clone)]
pub(crate) struct HostSparseExtentsRegistry {
    extents: std::sync::Arc<parking_lot::Mutex<HashMap<HostFileIdentity, HostSparseExtents>>>,
    has_sparse: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl HostSparseExtentsRegistry {
    pub(crate) fn new() -> Self {
        Self {
            extents: std::sync::Arc::new(parking_lot::Mutex::new(HashMap::new())),
            has_sparse: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }

    #[inline]
    pub(crate) fn has_host_sparse_extents(&self) -> bool {
        self.has_sparse.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Start a fresh (empty, `len`-byte) sparse-extent record for the host
    /// inode `inode`, read by the caller from the descriptor being opened.
    pub(crate) fn reset_host_sparse_extents_for_inode(
        &self,
        inode: carrick_vfs::vfs::InodeIdentity,
        len: u64,
    ) {
        self.reset_identity(
            HostFileIdentity {
                device: inode.dev,
                inode: inode.ino,
            },
            len,
        );
    }

    fn reset_identity(&self, identity: HostFileIdentity, len: u64) {
        self.has_sparse
            .store(true, std::sync::atomic::Ordering::Release);
        self.extents
            .lock()
            .insert(identity, HostSparseExtents::empty(len));
    }

    pub(crate) fn truncate_host_sparse_extents(&self, fd: i32, len: u64) {
        let Some(identity) = host_file_identity(fd) else {
            return;
        };
        let mut files = self.extents.lock();
        if len == 0 {
            self.has_sparse
                .store(true, std::sync::atomic::Ordering::Release);
            files.insert(identity, HostSparseExtents::empty(0));
        } else if let Some(extents) = files.get_mut(&identity) {
            extents.truncate(len);
        }
    }

    pub(crate) fn record_host_sparse_write(&self, fd: &HostFdRef, offset: u64, len: usize) {
        if !self.has_host_sparse_extents() {
            return;
        }
        let mut extents = self.extents.lock();
        if extents.is_empty() {
            return;
        }
        let Some(identity) = fd.inode_identity() else {
            return;
        };
        let identity = HostFileIdentity {
            device: identity.dev,
            inode: identity.ino,
        };
        if let Some(extents) = extents.get_mut(&identity) {
            extents.record_write(offset, len as u64);
        }
    }

    pub(crate) fn seek_host_sparse_extents(
        &self,
        fd: i32,
        offset: u64,
        data: bool,
    ) -> Option<Option<u64>> {
        if !self.has_host_sparse_extents() {
            return None;
        }
        let extents = self.extents.lock();
        if extents.is_empty() {
            return None;
        }
        let identity = host_file_identity(fd)?;
        extents
            .get(&identity)
            .map(|extents| extents.seek(offset, data))
    }
}

#[cfg(test)]
mod sparse_identity_tests {
    use super::*;
    use std::os::fd::IntoRawFd;

    #[test]
    fn sparse_writes_follow_owned_inode_across_path_replacement() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("sparse");
        let owner = HostFdRef::new(std::fs::File::create(&path).unwrap().into_raw_fd());
        let alias = owner.clone();
        let fs = FsState::new_with_host_resolver(None, None);
        fs.reset_host_sparse_extents_for_inode(owner.inode_identity().unwrap(), 16384);
        fs.record_host_sparse_write(&owner, 4096, 64);
        std::fs::remove_file(&path).unwrap();
        let replacement = HostFdRef::new(std::fs::File::create(&path).unwrap().into_raw_fd());
        fs.reset_host_sparse_extents_for_inode(replacement.inode_identity().unwrap(), 16384);
        fs.record_host_sparse_write(&alias, 8192, 64);
        fs.record_host_sparse_write(&replacement, 12288, 64);
        assert_eq!(
            fs.seek_host_sparse_extents(owner.raw(), 0, true),
            Some(Some(4096))
        );
        assert_eq!(
            fs.seek_host_sparse_extents(alias.raw(), 8192, true),
            Some(Some(8192))
        );
        assert_eq!(
            fs.seek_host_sparse_extents(replacement.raw(), 0, true),
            Some(Some(12288))
        );
        fs.truncate_host_sparse_extents(owner.raw(), 4096);
        assert_eq!(
            fs.seek_host_sparse_extents(alias.raw(), 0, true),
            Some(None)
        );
        assert_eq!(
            fs.seek_host_sparse_extents(replacement.raw(), 0, true),
            Some(Some(12288))
        );
    }
}

#[cfg(test)]
mod fork_clone_tests {
    use super::*;

    #[test]
    fn forked_runtime_io_shares_output_buffers_and_preserves_sink() {
        let parent = RuntimeIo::new();
        parent.stdout.lock().extend_from_slice(b"parent");
        parent.set_sink(StdioSink::Inherit);

        let child = parent.fork_clone();

        assert_eq!(&*child.stdout.lock(), b"parent");
        assert!(child.stderr.lock().is_empty());
        assert!(matches!(child.route(), StdioRoute::Inherit(_)));
        assert_eq!(&*parent.stdout.lock(), b"parent");
    }
}

#[cfg(test)]
mod stdio_sink_tests {
    use super::*;
    use crate::compat::{CompatReporter, SyscallArgs};
    use std::sync::Arc;

    #[cfg(target_os = "linux")]
    #[test]
    fn piped_stdout_with_full_host_pipe_has_no_pollout() {
        use std::os::fd::{FromRawFd, OwnedFd};
        let mut fds = [-1; 2];
        assert_eq!(
            unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) },
            0
        );
        // SAFETY: pipe2 just returned two distinct owned descriptors.
        let reader = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let writer = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        let bytes = [0u8; 4096];
        loop {
            let written = unsafe { libc::write(fds[1], bytes.as_ptr().cast(), bytes.len()) };
            if written < 0 {
                assert_eq!(
                    std::io::Error::last_os_error().raw_os_error(),
                    Some(libc::EAGAIN)
                );
                break;
            }
            assert_eq!(written as usize, bytes.len());
        }
        let _reader = reader;
        use std::os::fd::AsRawFd;
        let mut native = libc::pollfd {
            fd: writer.as_raw_fd(),
            events: libc::POLLOUT,
            revents: 0,
        };
        assert_eq!(unsafe { libc::poll(&mut native, 1, 0) }, 0);
        assert_eq!(native.revents, 0);
        let dispatcher = SyscallDispatcher::new();
        dispatcher.set_stdio_sink(StdioSink::Piped {
            stdout: PipedOutput::host(std::fs::File::from(writer)).unwrap(),
            stderr: PipedOutput::memory(Box::new(std::io::sink())),
        });
        assert_eq!(
            dispatcher.bare_stdio_poll_ready_events(1, crate::linux_abi::LINUX_POLLOUT),
            0
        );
    }

    /// A `Write` that records into a shared buffer so the test can read back
    /// what the guest's write(2) delivered.
    struct Recorder(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Recorder {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn write_fd(dispatcher: &mut SyscallDispatcher, fd: u64, bytes: &[u8]) -> DispatchOutcome {
        const BUF: u64 = 0x4000;
        let mut memory = LinearMemory::new(BUF, vec![0u8; 0x1000]);
        memory.write_bytes(BUF, bytes).unwrap();
        let reporter = CompatReporter::default();
        // Same two-phase-borrow idiom as tests/integration/address_space.rs:236.
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(
                    64,
                    SyscallArgs::from([fd, BUF, bytes.len() as u64, 0, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap()
    }

    #[test]
    fn write_to_fd1_and_fd2_lands_in_the_piped_sink_not_the_capture_buffer() {
        let out = Arc::new(Mutex::new(Vec::new()));
        let err = Arc::new(Mutex::new(Vec::new()));
        let mut dispatcher = SyscallDispatcher::new();
        dispatcher.set_stdio_sink(StdioSink::Piped {
            stdout: PipedOutput::memory(Box::new(Recorder(Arc::clone(&out)))),
            stderr: PipedOutput::memory(Box::new(Recorder(Arc::clone(&err)))),
        });

        assert_eq!(
            write_fd(&mut dispatcher, 1, b"hello"),
            DispatchOutcome::Returned { value: 5 }
        );
        assert_eq!(
            write_fd(&mut dispatcher, 2, b"oops\n"),
            DispatchOutcome::Returned { value: 5 }
        );

        assert_eq!(&*out.lock(), b"hello");
        assert_eq!(&*err.lock(), b"oops\n");
        assert!(
            dispatcher.stdout().is_empty(),
            "piped bytes must not also be captured"
        );
        assert!(dispatcher.stderr().is_empty());
    }

    #[test]
    fn captured_sink_fills_the_run_result_buffers() {
        let mut dispatcher = SyscallDispatcher::new();
        dispatcher.set_stdio_sink(StdioSink::Captured);
        assert_eq!(
            write_fd(&mut dispatcher, 1, b"kept"),
            DispatchOutcome::Returned { value: 4 }
        );
        assert_eq!(dispatcher.stdout(), b"kept");
    }

    #[test]
    fn piped_writer_errors_surface_as_the_guest_write_errno() {
        struct Broken;
        impl std::io::Write for Broken {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::from_raw_os_error(libc::EPIPE))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut dispatcher = SyscallDispatcher::new();
        dispatcher.set_stdio_sink(StdioSink::Piped {
            stdout: PipedOutput::memory(Box::new(Broken)),
            stderr: PipedOutput::memory(Box::new(std::io::sink())),
        });
        assert_eq!(
            write_fd(&mut dispatcher, 1, b"x"),
            DispatchOutcome::errno(crate::linux_abi::LINUX_EPIPE)
        );
    }

    #[test]
    fn forked_runtime_io_shares_the_piped_writer() {
        let out = Arc::new(Mutex::new(Vec::new()));
        let parent = RuntimeIo::new();
        parent.set_sink(StdioSink::Piped {
            stdout: PipedOutput::memory(Box::new(Recorder(Arc::clone(&out)))),
            stderr: PipedOutput::memory(Box::new(std::io::sink())),
        });
        let child = parent.fork_clone();
        let StdioRoute::Piped { stdout, .. } = child.route() else {
            panic!("a forked child must inherit the parent's piped route");
        };
        // UFCS: `std::io::Write` is not in scope in this module (nor via the
        // `dispatch` glob), and a trait import just for one call is noise.
        stdout.write_all(b"child").unwrap();
        assert_eq!(&*out.lock(), b"child");
    }

    #[test]
    fn forked_child_output_captured_into_parent_buffers() {
        let parent = SyscallDispatcher::new();
        parent.set_stdio_sink(StdioSink::Captured);
        let parent_context = parent.capture_one_task_context().unwrap();
        let parent_tid = parent_context.thread().registry_id();
        let child_tid = crate::thread::ThreadId::from_guest_supplied_tid(2);
        let mut child = parent.fork_clone_in_process(parent_tid, child_tid, 10, 11);
        *child.kernel_binding.write() = parent_context.task_binding();

        assert_eq!(
            write_fd(&mut child, 1, b"hello\n"),
            DispatchOutcome::Returned { value: 6 }
        );
        assert_eq!(parent.stdout(), b"hello\n");
    }

    #[test]
    fn forked_child_output_streamed_to_piped_sink() {
        let out = Arc::new(Mutex::new(Vec::new()));
        let err = Arc::new(Mutex::new(Vec::new()));
        let parent = SyscallDispatcher::new();
        parent.set_stdio_sink(StdioSink::Piped {
            stdout: PipedOutput::memory(Box::new(Recorder(Arc::clone(&out)))),
            stderr: PipedOutput::memory(Box::new(Recorder(Arc::clone(&err)))),
        });
        let parent_context = parent.capture_one_task_context().unwrap();
        let parent_tid = parent_context.thread().registry_id();
        let child_tid = crate::thread::ThreadId::from_guest_supplied_tid(2);
        let mut child = parent.fork_clone_in_process(parent_tid, child_tid, 10, 11);
        *child.kernel_binding.write() = parent_context.task_binding();

        assert_eq!(
            write_fd(&mut child, 1, b"hello from child\n"),
            DispatchOutcome::Returned { value: 17 }
        );
        assert_eq!(&*out.lock(), b"hello from child\n");
        assert!(parent.stdout().is_empty());
    }

    #[test]
    fn interleaved_parent_and_child_writes_preserve_pipeline_order() {
        let mut parent = SyscallDispatcher::new();
        parent.set_stdio_sink(StdioSink::Captured);
        let parent_context = parent.capture_one_task_context().unwrap();
        let parent_tid = parent_context.thread().registry_id();
        let child_tid = crate::thread::ThreadId::from_guest_supplied_tid(2);
        let mut child = parent.fork_clone_in_process(parent_tid, child_tid, 10, 11);
        *child.kernel_binding.write() = parent_context.task_binding();

        assert_eq!(
            write_fd(&mut parent, 1, b"parent first\n"),
            DispatchOutcome::Returned { value: 13 }
        );
        assert_eq!(
            write_fd(&mut child, 1, b"child second\n"),
            DispatchOutcome::Returned { value: 13 }
        );
        assert_eq!(
            write_fd(&mut parent, 1, b"parent third\n"),
            DispatchOutcome::Returned { value: 13 }
        );
        assert_eq!(
            write_fd(&mut child, 1, b"child fourth\n"),
            DispatchOutcome::Returned { value: 13 }
        );

        assert_eq!(
            parent.stdout(),
            b"parent first\nchild second\nparent third\nchild fourth\n"
        );
    }

    #[test]
    fn stderr_kept_separate_from_stdout_across_fork() {
        let mut parent = SyscallDispatcher::new();
        parent.set_stdio_sink(StdioSink::Captured);
        let parent_context = parent.capture_one_task_context().unwrap();
        let parent_tid = parent_context.thread().registry_id();
        let child_tid = crate::thread::ThreadId::from_guest_supplied_tid(2);
        let mut child = parent.fork_clone_in_process(parent_tid, child_tid, 10, 11);
        *child.kernel_binding.write() = parent_context.task_binding();

        assert_eq!(
            write_fd(&mut parent, 1, b"parent out\n"),
            DispatchOutcome::Returned { value: 11 }
        );
        assert_eq!(
            write_fd(&mut child, 2, b"child err\n"),
            DispatchOutcome::Returned { value: 10 }
        );
        assert_eq!(
            write_fd(&mut child, 1, b"child out\n"),
            DispatchOutcome::Returned { value: 10 }
        );
        assert_eq!(
            write_fd(&mut parent, 2, b"parent err\n"),
            DispatchOutcome::Returned { value: 11 }
        );

        assert_eq!(parent.stdout(), b"parent out\nchild out\n");
        assert_eq!(parent.stderr(), b"child err\nparent err\n");
    }

    fn dup_fd(dispatcher: &mut SyscallDispatcher, oldfd: u64) -> DispatchOutcome {
        let mut memory = LinearMemory::new(0, vec![]);
        let reporter = CompatReporter::default();
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(23, SyscallArgs::from([oldfd, 0, 0, 0, 0, 0])),
                &mut memory,
                &reporter,
            )
            .unwrap()
    }

    fn dup3_fd(
        dispatcher: &mut SyscallDispatcher,
        oldfd: u64,
        newfd: u64,
        flags: u64,
    ) -> DispatchOutcome {
        let mut memory = LinearMemory::new(0, vec![]);
        let reporter = CompatReporter::default();
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(24, SyscallArgs::from([oldfd, newfd, flags, 0, 0, 0])),
                &mut memory,
                &reporter,
            )
            .unwrap()
    }

    fn close_fd(dispatcher: &mut SyscallDispatcher, fd: u64) -> DispatchOutcome {
        let mut memory = LinearMemory::new(0, vec![]);
        let reporter = CompatReporter::default();
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(57, SyscallArgs::from([fd, 0, 0, 0, 0, 0])),
                &mut memory,
                &reporter,
            )
            .unwrap()
    }

    #[test]
    fn inherit_dup_redirection_sequence_returns_success() {
        let saved_flags = unsafe { libc::fcntl(1, libc::F_GETFL) };
        let mut dispatcher = SyscallDispatcher::new();
        dispatcher.set_stdio_sink(StdioSink::Inherit);

        // exec 3>&1
        assert_eq!(
            dup3_fd(&mut dispatcher, 1, 3, 0),
            DispatchOutcome::Returned { value: 3 }
        );
        // echo via3 >&3 (direct write to 3)
        assert_eq!(
            write_fd(&mut dispatcher, 3, b"via3\n"),
            DispatchOutcome::Returned { value: 5 }
        );
        // echo via3 >&3 (shell redirection dance: save 1 to 10, dup 3 to 1, write 1, restore 1, close 10)
        assert_eq!(
            dup3_fd(&mut dispatcher, 1, 10, 0),
            DispatchOutcome::Returned { value: 10 }
        );
        assert_eq!(
            dup3_fd(&mut dispatcher, 3, 1, 0),
            DispatchOutcome::Returned { value: 1 }
        );
        assert_eq!(
            write_fd(&mut dispatcher, 1, b"via3\n"),
            DispatchOutcome::Returned { value: 5 }
        );
        assert_eq!(
            dup3_fd(&mut dispatcher, 10, 1, 0),
            DispatchOutcome::Returned { value: 1 }
        );
        assert_eq!(
            close_fd(&mut dispatcher, 10),
            DispatchOutcome::Returned { value: 0 }
        );
        if saved_flags >= 0 {
            unsafe { libc::fcntl(1, libc::F_SETFL, saved_flags) };
        }
    }

    #[test]
    fn captured_dup_redirection_captures_to_stdout() {
        let mut dispatcher = SyscallDispatcher::new();
        dispatcher.set_stdio_sink(StdioSink::Captured);

        // exec 3>&1
        assert_eq!(
            dup3_fd(&mut dispatcher, 1, 3, 0),
            DispatchOutcome::Returned { value: 3 }
        );
        // write to fd 3
        assert_eq!(
            write_fd(&mut dispatcher, 3, b"via3\n"),
            DispatchOutcome::Returned { value: 5 }
        );
        // shell redirection dance
        assert_eq!(
            dup3_fd(&mut dispatcher, 1, 10, 0),
            DispatchOutcome::Returned { value: 10 }
        );
        assert_eq!(
            dup3_fd(&mut dispatcher, 3, 1, 0),
            DispatchOutcome::Returned { value: 1 }
        );
        assert_eq!(
            write_fd(&mut dispatcher, 1, b"via1\n"),
            DispatchOutcome::Returned { value: 5 }
        );
        assert_eq!(
            dup3_fd(&mut dispatcher, 10, 1, 0),
            DispatchOutcome::Returned { value: 1 }
        );
        assert_eq!(
            close_fd(&mut dispatcher, 10),
            DispatchOutcome::Returned { value: 0 }
        );

        assert_eq!(dispatcher.stdout(), b"via3\nvia1\n");
    }

    #[test]
    fn captured_stream_separation_with_dup2() {
        let mut dispatcher = SyscallDispatcher::new();
        dispatcher.set_stdio_sink(StdioSink::Captured);

        assert_eq!(
            write_fd(&mut dispatcher, 1, b"OUT\n"),
            DispatchOutcome::Returned { value: 4 }
        );
        // 1>&2: redirect stdout to stderr
        assert_eq!(
            dup3_fd(&mut dispatcher, 2, 1, 0),
            DispatchOutcome::Returned { value: 1 }
        );
        assert_eq!(
            write_fd(&mut dispatcher, 1, b"ERR\n"),
            DispatchOutcome::Returned { value: 4 }
        );
        assert_eq!(dispatcher.stdout(), b"OUT\n");
        assert_eq!(dispatcher.stderr(), b"ERR\n");
    }

    #[test]
    fn child_writes_to_duped_stdio_after_fork_captured() {
        let mut parent = SyscallDispatcher::new();
        parent.set_stdio_sink(StdioSink::Captured);

        // dup 1 to 3
        assert_eq!(
            dup_fd(&mut parent, 1),
            DispatchOutcome::Returned { value: 3 }
        );

        let parent_context = parent.capture_one_task_context().unwrap();
        let parent_tid = parent_context.thread().registry_id();
        let child_tid = crate::thread::ThreadId::from_guest_supplied_tid(2);
        let mut child = parent.fork_clone_in_process(parent_tid, child_tid, 10, 11);
        *child.kernel_binding.write() = parent_context.task_binding();

        assert_eq!(
            write_fd(&mut child, 3, b"child via 3\n"),
            DispatchOutcome::Returned { value: 12 }
        );
        assert_eq!(parent.stdout(), b"child via 3\n");
    }

    #[test]
    fn piped_dup_and_stream_separation() {
        let out = Arc::new(Mutex::new(Vec::new()));
        let err = Arc::new(Mutex::new(Vec::new()));
        let mut dispatcher = SyscallDispatcher::new();
        dispatcher.set_stdio_sink(StdioSink::Piped {
            stdout: PipedOutput::memory(Box::new(Recorder(Arc::clone(&out)))),
            stderr: PipedOutput::memory(Box::new(Recorder(Arc::clone(&err)))),
        });

        // exec 3>&1
        assert_eq!(
            dup3_fd(&mut dispatcher, 1, 3, 0),
            DispatchOutcome::Returned { value: 3 }
        );
        assert_eq!(
            write_fd(&mut dispatcher, 3, b"piped 3\n"),
            DispatchOutcome::Returned { value: 8 }
        );
        assert_eq!(&*out.lock(), b"piped 3\n");

        // 1>&2
        assert_eq!(
            dup3_fd(&mut dispatcher, 2, 1, 0),
            DispatchOutcome::Returned { value: 1 }
        );
        assert_eq!(
            write_fd(&mut dispatcher, 1, b"piped err\n"),
            DispatchOutcome::Returned { value: 10 }
        );
        assert_eq!(&*err.lock(), b"piped err\n");
    }

    #[test]
    fn try_rootfs_vfs_mut_fails_when_shared() {
        let mut fs = FsState::new_with_host_resolver(None, None);
        assert!(fs.try_rootfs_vfs_mut().is_ok());
        let _shared = std::sync::Arc::clone(&fs.rootfs_vfs);
        assert!(matches!(
            fs.try_rootfs_vfs_mut(),
            Err(crate::run_result::RuntimeError::Configuration(_))
        ));
    }

    #[test]
    fn independent_kernels_keep_all_fs_generations_and_cached_names_isolated() {
        let scratch_a = tempfile::tempdir().unwrap();
        let scratch_b = tempfile::tempdir().unwrap();
        let mut a = SyscallDispatcher::new();
        let mut b = SyscallDispatcher::new();
        a.set_fs_backend(Box::new(
            carrick_vfs::fs_backend::HostFsBackend::from_path(scratch_a.path()).unwrap(),
        ));
        b.set_fs_backend(Box::new(
            carrick_vfs::fs_backend::HostFsBackend::from_path(scratch_b.path()).unwrap(),
        ));
        let snapshot = |c: &carrick_vfs::fs_resolve_cache::FsCacheCoherence| {
            [
                c.current_generation(),
                c.current_dir_generation(),
                c.current_marker_generation(),
                c.current_meta_generation(),
            ]
        };
        b.fs.rootfs_vfs
            .overlay
            .set_file_contents("/stable", b"b".to_vec())
            .unwrap();
        b.fs.rootfs_vfs.dentry_stat("/stable", true).unwrap();
        let c = &b.fs.rootfs_vfs.dentry_cache.coherence;
        let before = snapshot(c);
        b.fs.resolve_cache
            .put("/stable".into(), "/stable".into(), before[0], Vec::new());
        let opens = b.fs.rootfs_vfs.dentry_cache.host_open_count();
        a.fs.rootfs_vfs.overlay.make_dir("/old").unwrap();
        a.fs.rootfs_vfs
            .overlay
            .rename_overlay_entry("/old", "/new")
            .unwrap();
        a.fs.rootfs_vfs
            .overlay
            .create_socket("/socket", 0o600)
            .unwrap();
        a.fs.rootfs_vfs.set_mode("/socket", 0o644).unwrap();
        assert_eq!(snapshot(c), before);
        assert_eq!(
            b.fs.resolve_cache
                .get("/stable", c.current_generation())
                .map(|hit| hit.path)
                .as_deref(),
            Some("/stable")
        );
        b.fs.rootfs_vfs.dentry_stat("/stable", true).unwrap();
        assert_eq!(
            b.fs.rootfs_vfs.dentry_cache.host_open_count(),
            opens,
            "unrelated cohort must not reconcile cached names"
        );
    }
}
