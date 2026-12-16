//! Exact Kernel resource authority captured at a dispatch or lifecycle boundary.
//!
//! Helpers in the filesystem and credential subsystems are intentionally not
//! allowed to recapture the dispatcher binding. The outer boundary installs the
//! caller's already captured objects here for the duration of the operation.

use std::cell::{Cell, RefCell};
use std::sync::Arc;

use carrick_fatal::carrick_fatal;

pub(super) struct CapturedResources {
    file_lease: Option<crate::kernel::objects::FileTableFunctionalLease>,
    files_finished: bool,
    io_rearm: Option<super::net::IoRearm>,
    resources: Arc<crate::kernel::ThreadResources>,
    /// A table published by unshare/close_range inside this exact scope.
    /// Ordinary dispatch reads the already captured ThreadResources table.
    files_override: Option<Arc<crate::kernel::FileTable>>,
    shared: Arc<crate::kernel::TaskShared>,
    /// The task whose resource limits apply to this operation.
    ///
    /// Captured here for the same reason the credentials are: enforcement sites
    /// deep in the filesystem and memory subsystems take only `&self` and must
    /// not re-derive the binding. Rlimits moved onto the task so a PEER can
    /// write them (`prlimit(pid, …)`), so a reader that still consulted the
    /// dispatcher's private copy would not see a limit another process had set.
    task: crate::kernel::TaskRef,
    /// A native member's network call (#231): the member's own identity,
    /// which every identity read in this scope answers instead of the
    /// borrowed context's.
    native_caller: Option<Arc<super::net::native::NativeNetCaller>>,
}

impl CapturedResources {
    pub(super) fn from_context(context: &crate::kernel::KernelContext) -> Self {
        Self {
            file_lease: None,
            files_finished: false,
            io_rearm: None,
            resources: Arc::clone(context.resources()),
            files_override: None,
            shared: Arc::clone(context.shared()),
            task: Arc::clone(context.task()),
            native_caller: None,
        }
    }

    pub(super) fn credentials(&self) -> Arc<crate::kernel::Credentials> {
        match &self.native_caller {
            Some(caller) => caller.credentials(),
            None => self.resources.credentials(),
        }
    }

    pub(super) fn fs_context(&self) -> Arc<crate::kernel::FsContext> {
        self.resources.fs_context()
    }

    pub(super) fn files(&self) -> Arc<crate::kernel::FileTable> {
        if self.files_finished {
            carrick_fatal!(
                "dispatch::host_wait",
                "file authority used after owned host operation boundary"
            );
        }
        Arc::clone(self.files_ref())
    }

    fn files_ref(&self) -> &Arc<crate::kernel::FileTable> {
        self.files_override
            .as_ref()
            .unwrap_or_else(|| self.resources.files_ref())
    }

    pub(super) fn mm(&self) -> Arc<crate::kernel::Mm> {
        self.shared.mm()
    }

    pub(super) fn task(&self) -> crate::kernel::TaskRef {
        Arc::clone(&self.task)
    }
}

struct CapturedResourcesStack {
    inline: [Option<CapturedResources>; 4],
    len: usize,
    heap: Vec<CapturedResources>,
    /// The filesystem authority of the native process a carrier host-file
    /// service runs for ([`with_native_fs_scope`]); consulted only when no
    /// task's resources are captured.
    native_fs: Option<NativeFsAuthority>,
}

impl CapturedResourcesStack {
    const fn new() -> Self {
        Self {
            inline: [None, None, None, None],
            len: 0,
            heap: Vec::new(),
            native_fs: None,
        }
    }

    fn is_empty(&self) -> bool {
        self.len == 0 && self.heap.is_empty()
    }

    fn len(&self) -> usize {
        self.len + self.heap.len()
    }

    fn push(&mut self, item: CapturedResources) {
        if self.heap.is_empty() && self.len < 4 {
            self.inline[self.len] = Some(item);
            self.len += 1;
        } else {
            self.heap.push(item);
        }
    }

    fn pop(&mut self) -> Option<CapturedResources> {
        if let Some(item) = self.heap.pop() {
            Some(item)
        } else if self.len > 0 {
            self.len -= 1;
            self.inline[self.len].take()
        } else {
            None
        }
    }

    fn last(&self) -> Option<&CapturedResources> {
        if let Some(item) = self.heap.last() {
            Some(item)
        } else if self.len > 0 {
            self.inline[self.len - 1].as_ref()
        } else {
            None
        }
    }

    fn last_mut(&mut self) -> Option<&mut CapturedResources> {
        if self.heap.last().is_some() {
            self.heap.last_mut()
        } else if self.len > 0 {
            self.inline[self.len - 1].as_mut()
        } else {
            None
        }
    }
}

thread_local! {
    static CAPTURED_RESOURCES: RefCell<CapturedResourcesStack> =
        const { RefCell::new(CapturedResourcesStack::new()) };
    static ACTIVE_CONTEXT: Cell<*const crate::kernel::KernelContext> =
        const { Cell::new(std::ptr::null()) };
    static RETIRING_FILE_TABLES: RefCell<Vec<Arc<crate::kernel::FileTable>>> =
        const { RefCell::new(Vec::new()) };
}

/// Filesystem authority of a ring-owned (native) process for one carrier
/// host-file service: its credentials and its filesystem context (cwd,
/// root). It deliberately has no host task, file table or MM: a native
/// process's descriptors live in its ring namespace, so any helper that
/// reaches for a host fd table inside this scope escapes it and fails closed.
#[derive(Clone)]
pub struct NativeFsAuthority {
    pub(super) executable: Option<Arc<dyn carrick_hal::fork_stock::ExecutableIdentity>>,
    pub(super) credentials: Arc<crate::kernel::Credentials>,
    pub(super) fs_context: Arc<crate::kernel::FsContext>,
}

impl std::fmt::Debug for NativeFsAuthority {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NativeFsAuthority")
            .finish_non_exhaustive()
    }
}

impl NativeFsAuthority {
    pub fn new(
        credentials: Arc<crate::kernel::Credentials>,
        fs_context: Arc<crate::kernel::FsContext>,
    ) -> Self {
        Self {
            credentials,
            fs_context,
            executable: None,
        }
    }
}

/// Weak handle to a live root thread's filesystem context for op-14
/// (`GRANT_OP_ROOT_FORK_SEED`) crossings owned by a carrier engine whose
/// teardown outlives the root dispatcher and EL1 aperture (e.g. soft A64).
///
/// Holding only a `Weak` thread reference guarantees the carrier engine never
/// extends `FileTable` or IPC-binding lifetimes past aperture retirement,
/// while still reading the root's live `FsContext` across `chdir`/`chroot`
/// and refusing a recycled thread identity.
///
/// External code cannot construct a `WeakHostRootForkSeed` directly (fields
/// are private) or capture one from a numeric TID instead of `&KernelContext`:
/// ```compile_fail,E0451
/// use carrick_kernel::dispatch::resources::WeakHostRootForkSeed;
/// fn forge() -> WeakHostRootForkSeed {
///     WeakHostRootForkSeed {
///         thread: std::sync::Weak::new(),
///         key: todo!(),
///     }
/// }
/// ```
/// ```compile_fail,E0308
/// use carrick_kernel::dispatch::resources::WeakHostRootForkSeed;
/// fn forge_from_tid() -> WeakHostRootForkSeed {
///     WeakHostRootForkSeed::capture(&1i32)
/// }
/// ```
/// ```compile_fail,E0599
/// use carrick_kernel::dispatch::resources::WeakHostRootForkSeed;
/// fn duplicate(seed: &WeakHostRootForkSeed) -> WeakHostRootForkSeed {
///     seed.clone()
/// }
/// ```
pub struct WeakHostRootForkSeed {
    thread: std::sync::Weak<crate::kernel::objects::Thread>,
    key: crate::kernel::objects::ThreadKey,
}

impl WeakHostRootForkSeed {
    pub fn capture(context: &crate::kernel::KernelContext) -> Self {
        Self {
            thread: Arc::downgrade(context.thread()),
            key: context.thread().key(),
        }
    }

    pub fn seed_fork(&self, record: &mut carrick_core_abi::service::RootForkSeed) -> bool {
        let Some(thread) = self.thread.upgrade() else {
            return false;
        };
        if thread.key() != self.key {
            return false;
        }
        thread
            .fs_context()
            .with_cwd_and_root(|cwd, root| record.serve(cwd.as_bytes(), root.map(str::as_bytes)))
    }
}

/// Host-owned resources of a root whose execution has moved to the ring.
///
/// This custody deliberately exposes neither a host descriptor table nor an
/// execution lease. Files opened with it belong to the caller's ring table.
/// Credentials include supplementary groups and umask; limits remain attached
/// to the task so a peer's prlimit update is visible to the next operation.
#[derive(Clone)]
pub struct HostRootResources {
    binding: crate::kernel::KernelTaskBinding,
    thread: crate::kernel::objects::ThreadKey,
}

impl HostRootResources {
    /// Seed the ring child's own filesystem values from the exact live root.
    /// Both carrier transports call this owner while the forking root is stopped.
    pub fn seed_fork(&self, record: &mut carrick_core_abi::service::RootForkSeed) -> bool {
        let Ok(snapshot) = self.snapshot() else {
            return false;
        };
        snapshot
            .filesystem
            .fs_context
            .with_cwd_and_root(|cwd, root| record.serve(cwd.as_bytes(), root.map(str::as_bytes)))
    }

    pub fn capture(context: &crate::kernel::KernelContext) -> Self {
        Self {
            binding: context.task_binding(),
            thread: context.thread().key(),
        }
    }

    /// Capture the current resource generation, including credential COW
    /// replacements, while rejecting a reused numeric thread identity.
    pub fn snapshot(&self) -> Result<HostRootResourceSnapshot, crate::kernel::KernelError> {
        let context = self.binding.capture(self.thread.tid)?;
        if context.thread().key() != self.thread {
            return Err(crate::kernel::KernelError::StaleTaskBinding(
                self.binding.task_id(),
            ));
        }
        Ok(HostRootResourceSnapshot {
            filesystem: NativeFsAuthority::new(
                context.resources().credentials(),
                context.resources().fs_context(),
            ),
            limits: Arc::clone(context.task()),
            files: context.resources().files(),
        })
    }
}

pub struct HostRootResourceSnapshot {
    filesystem: NativeFsAuthority,
    limits: crate::kernel::TaskRef,
    files: Arc<crate::kernel::FileTable>,
}

impl HostRootResourceSnapshot {
    pub fn filesystem(&self) -> &NativeFsAuthority {
        &self.filesystem
    }

    pub fn rlimits(&self) -> crate::kernel::RlimitSet {
        self.limits.rlimits()
    }

    /// The root's own host-table description at `fd`, if any.
    pub(crate) fn host_description(&self, fd: i32) -> Option<Arc<crate::kernel::FileDescription>> {
        let number = crate::kernel::FileSlotNumber::for_open_fd(fd).ok()?;
        Some(self.files.slot(number)?.description)
    }
}

/// Run `operation` with `authority` as the credentials and filesystem
/// context the filesystem helpers read. Never nests inside a host task's
/// captured scope: the two authorities must not mix.
pub(super) fn with_native_fs_scope<R>(
    authority: &NativeFsAuthority,
    operation: impl FnOnce() -> R,
) -> Option<R> {
    if !executor_boundary_is_clear() {
        return None;
    }
    struct Restore;
    impl Drop for Restore {
        fn drop(&mut self) {
            CAPTURED_RESOURCES.with(|stack| stack.borrow_mut().native_fs.take());
        }
    }
    CAPTURED_RESOURCES.with(|stack| stack.borrow_mut().native_fs = Some(authority.clone()));
    let _restore = Restore;
    Some(operation())
}

/// Whether a carrier host-file service runs for a native process on this
/// thread ([`with_native_fs_scope`]) with no task's resources captured: the
/// scope has no host file table or MM, so reaching for one is an escape.
/// Production fails closed on the absent table; test builds, whose
/// dispatcher helpers fall back to a test task, ask this first.
pub(super) fn in_native_fs_scope() -> bool {
    CAPTURED_RESOURCES.with(|stack| {
        let stack = stack.borrow();
        stack.is_empty() && stack.native_fs.is_some()
    })
}

/// Exhaustive current-thread resource-scope audit used before an executor is
/// allowed to load another logical task.
pub fn executor_boundary_is_clear() -> bool {
    ACTIVE_CONTEXT.with(|active| active.get().is_null())
        && CAPTURED_RESOURCES.with(|stack| stack.borrow().is_empty())
        && RETIRING_FILE_TABLES.with(|stack| stack.borrow().is_empty())
        && CAPTURED_RESOURCES.with(|stack| stack.borrow().native_fs.is_none())
}

#[cfg(any(test, feature = "test-support"))]
pub fn with_dirty_captured_resources_for_executor_test<R>(
    context: &crate::kernel::KernelContext,
    operation: impl FnOnce() -> R,
) -> R {
    with_captured_resources(context, operation)
}

#[cfg(any(test, feature = "test-support"))]
pub fn with_dirty_retiring_resources_for_executor_test<R>(
    files: Arc<crate::kernel::FileTable>,
    operation: impl FnOnce() -> R,
) -> R {
    with_retiring_file_table(files, operation)
}

#[cfg(any(test, feature = "test-support"))]
pub struct ExecutorBoundaryResourcesTestGuard {
    context: Box<crate::kernel::KernelContext>,
}

#[cfg(any(test, feature = "test-support"))]
impl Drop for ExecutorBoundaryResourcesTestGuard {
    fn drop(&mut self) {
        RETIRING_FILE_TABLES.with(|stack| {
            stack.borrow_mut().pop();
        });
        CAPTURED_RESOURCES.with(|stack| {
            stack.borrow_mut().pop();
        });
        ACTIVE_CONTEXT.with(|active| {
            assert!(std::ptr::eq(active.get(), self.context.as_ref()));
            active.set(std::ptr::null());
        });
    }
}

// Test fixture reachable through `test-support`, so `cfg(test)` is not set
// for it and clippy's `allow-{unwrap,expect}-in-tests` does not apply.
#[cfg(any(test, feature = "test-support"))]
#[allow(clippy::expect_used, clippy::unwrap_used)]
pub fn dirty_executor_boundary_resources_guard_for_test() -> ExecutorBoundaryResourcesTestGuard {
    let dispatcher = crate::dispatch::SyscallDispatcher::new();
    let context = Box::new(
        dispatcher
            .capture_one_task_context()
            .expect("capture test resource context"),
    );
    let resources = CapturedResources::from_context(&context);
    let files = resources.files();
    ACTIVE_CONTEXT.with(|active| {
        assert!(active.replace(context.as_ref()).is_null());
    });
    CAPTURED_RESOURCES.with(|stack| stack.borrow_mut().push(resources));
    RETIRING_FILE_TABLES.with(|stack| stack.borrow_mut().push(files));
    ExecutorBoundaryResourcesTestGuard { context }
}

pub(super) fn with_captured_resources<R>(
    context: &crate::kernel::KernelContext,
    operation: impl FnOnce() -> R,
) -> R {
    // Pointer identity is sufficient because the marker exists only for this
    // dynamic borrow: that KernelContext cannot be dropped or replaced at the
    // same address until the scope unwinds and Restore clears the marker.
    if ACTIVE_CONTEXT.with(|active| std::ptr::eq(active.get(), context)) {
        // Already inside this context's dispatch scope: a nested call is part
        // of the window the OUTER frame is already charging, so it must not
        // charge again.
        return operation();
    }
    // The outermost dispatch scope runs on the guest thread, so it is where
    // that thread's SYSTEM time is claimed. Claiming is not measuring: this
    // opens (or, far more often, simply confirms) the host thread's charge
    // window for this logical thread and costs no host syscall while the
    // executor keeps servicing the same thread. The clock is read when the
    // charged identity changes, when the guest reads its own accounting, and
    // when the executor closes the residency. See `Thread::system_ns`.
    context.thread().open_system_charge_window();
    with_resource_scope(CapturedResources::from_context(context), context, operation)
}

/// Run `operation` against the kernel context whose dispatch scope is active
/// on this thread, if any. Syscalls that must answer *about the calling Linux
/// process* — rather than about the host process, which under HVPatch holds
/// every Linux process at once — read the calling task through here.
///
/// Returns `None` outside any dispatch scope, which is the honest answer: the
/// caller then has no task to describe and must say so rather than substitute
/// some other process's numbers.
pub(crate) fn with_active_context<R>(
    operation: impl FnOnce(&crate::kernel::KernelContext) -> R,
) -> Option<R> {
    ACTIVE_CONTEXT.with(|active| {
        let context = active.get();
        // SAFETY: the scope guard that publishes this pointer keeps the
        // referent borrowed for as long as it is non-null here, and restores
        // the previous value on both return and unwind.
        (!context.is_null()).then(|| operation(unsafe { &*context }))
    })
}

/// Run one native network call (#231) against `context`'s resources with
/// `files` as its descriptor table: the caller's socket, alone, under the
/// number the call names. The caller's identity is `caller`'s: every
/// credential, capability and pid read in the scope answers the native
/// member's own, never `context`'s. Namespaces and the container stay
/// `context`'s (one run shares them); no descriptor of `context`'s own
/// table is visible.
pub(super) fn with_native_net_scope<R>(
    context: &crate::kernel::KernelContext,
    files: Arc<crate::kernel::FileTable>,
    caller: Arc<super::net::native::NativeNetCaller>,
    operation: impl FnOnce() -> R,
) -> R {
    let mut resources = CapturedResources::from_context(context);
    resources.files_override = Some(files);
    resources.native_caller = Some(caller);
    with_resource_scope(resources, context, operation)
}

/// The native member whose network call this scope runs (#231), if any.
pub(super) fn native_net_caller() -> Option<Arc<super::net::native::NativeNetCaller>> {
    CAPTURED_RESOURCES.with(|stack| {
        stack
            .borrow()
            .last()
            .and_then(|resources| resources.native_caller.clone())
    })
}

#[cfg(test)]
pub(super) fn with_resources<R>(resources: CapturedResources, operation: impl FnOnce() -> R) -> R {
    with_resource_scope(resources, std::ptr::null(), operation)
}

fn with_resource_scope<R>(
    mut resources: CapturedResources,
    context: *const crate::kernel::KernelContext,
    operation: impl FnOnce() -> R,
) -> R {
    resources.file_lease = Some(
        resources
            .files_ref()
            .acquire_functional_lease()
            .unwrap_or_else(|| {
                tracing::error!(
                    file_table = ?resources.files_ref().id(),
                    "captured operation reached a draining FileTable generation"
                );
                carrick_fatal!(
                    "dispatch::file_table_lease",
                    "captured operation reached a draining FileTable generation"
                );
            }),
    );
    struct Restore {
        context: *const crate::kernel::KernelContext,
    }

    impl Drop for Restore {
        fn drop(&mut self) {
            CAPTURED_RESOURCES.with(|stack| {
                stack.borrow_mut().pop();
            });
            ACTIVE_CONTEXT.with(|active| active.set(self.context));
        }
    }

    if resources.native_caller.is_none() {
        // A scope nested in a native member's network call keeps that
        // member's identity: the run root's never answers for it.
        resources.native_caller = native_net_caller();
    }
    let previous = ACTIVE_CONTEXT.with(|active| active.replace(context));
    CAPTURED_RESOURCES.with(|stack| stack.borrow_mut().push(resources));
    let _restore = Restore { context: previous };
    operation()
}

/// Capture from the handler's selected endpoint, never from a second fd lookup.
pub(super) fn stage_io_rearm(
    context: &crate::kernel::KernelContext,
    rearm: super::net::IoRearm,
) -> Result<(), super::DispatchError> {
    if !ACTIVE_CONTEXT.with(|active| std::ptr::eq(active.get(), context)) {
        return Err(super::DispatchError::HostWaitResourceScope);
    }
    CAPTURED_RESOURCES.with(|stack| {
        let mut stack = stack.borrow_mut();
        let resources = stack
            .last_mut()
            .ok_or(super::DispatchError::HostWaitResourceScope)?;
        if resources.files_finished {
            return Err(super::DispatchError::HostWaitResourceScope);
        }
        if resources.io_rearm.is_none() {
            resources.io_rearm = Some(rearm);
        }
        Ok(())
    })
}

pub(super) fn stage_write_rearm(
    context: &crate::kernel::KernelContext,
    rearm: super::net::WriteRearm,
) -> Result<(), super::DispatchError> {
    stage_io_rearm(context, rearm)
}

/// Consume only owned completion state; no file-table use is reacquired.
pub(super) fn take_io_rearm() -> Option<super::net::IoRearm> {
    CAPTURED_RESOURCES.with(|stack| {
        stack
            .borrow_mut()
            .last_mut()
            .and_then(|scope| scope.io_rearm.take())
    })
}

pub(super) fn files_finished() -> bool {
    CAPTURED_RESOURCES.with(|stack| {
        stack
            .borrow()
            .last()
            .is_some_and(|scope| scope.files_finished)
    })
}

/// Consume this dispatch's file-table access before an owned host operation.
/// No file-table lookup is permitted afterwards: callers must have pinned all
/// endpoints and must return the operation's result without recapturing files.
/// Keeping even a reacquired lease while waiting for P would recreate the
/// retirement cycle this boundary breaks.
pub(super) fn finish_files_for_host_wait(
    context: &crate::kernel::KernelContext,
) -> Result<(), super::DispatchError> {
    let active = ACTIVE_CONTEXT.with(Cell::get);
    if active.is_null() && CAPTURED_RESOURCES.with(|stack| stack.borrow().is_empty()) {
        // Public MM/scheduler seam used outside a filesystem dispatch scope.
        return Ok(());
    }
    if !std::ptr::eq(active, context) {
        return Err(super::DispatchError::HostWaitResourceScope);
    }
    let lease = CAPTURED_RESOURCES.with(|stack| {
        let mut stack = stack.borrow_mut();
        // An outer, different context could retain another blocking lease.
        if stack.len() != 1 {
            return Err(super::DispatchError::HostWaitResourceScope);
        }
        let resources = stack
            .last_mut()
            .ok_or(super::DispatchError::HostWaitResourceScope)?;
        if resources.files_finished {
            return Err(super::DispatchError::HostWaitResourceScope);
        }
        resources.files_finished = true;
        Ok(resources.file_lease.take())
    })?;
    drop(lease);
    Ok(())
}

/// Update the active dispatch scope's captured file table and lease when a task
/// transitions to a successor file table (e.g. unshare or close_range unshare).
/// Releases the functional lease on the old file table so it can drain without
/// self-deadlock, and acquires a lease on the new table.
pub(crate) fn update_captured_file_table(new_files: &Arc<crate::kernel::FileTable>) {
    CAPTURED_RESOURCES.with(|stack| {
        let mut stack = stack.borrow_mut();
        if let Some(resources) = stack.last_mut() {
            resources.file_lease = None;
            resources.files_override = Some(Arc::clone(new_files));
            resources.file_lease =
                Some(new_files.acquire_functional_lease().unwrap_or_else(|| {
                    carrick_fatal!(
                        "dispatch::file_table_lease",
                        "new FileTable reached a draining FileTable generation"
                    );
                }));
        }
    });
}

pub(super) fn with_retiring_file_table<R>(
    files: Arc<crate::kernel::FileTable>,
    operation: impl FnOnce() -> R,
) -> R {
    struct Pop;

    impl Drop for Pop {
        fn drop(&mut self) {
            RETIRING_FILE_TABLES.with(|stack| {
                stack.borrow_mut().pop();
            });
        }
    }

    RETIRING_FILE_TABLES.with(|stack| stack.borrow_mut().push(files));
    let _pop = Pop;
    operation()
}

/// This operation's resource limits, from the captured task.
///
/// `None` only where no boundary has installed a binding (unit tests and lanes
/// with no kernel graph); callers fall back to the defaults.
pub(crate) fn rlimits() -> Option<crate::kernel::RlimitSet> {
    CAPTURED_RESOURCES.with(|stack| {
        stack
            .borrow()
            .last()
            .map(|resources| resources.task().rlimits())
    })
}

pub(super) fn task() -> Option<crate::kernel::TaskRef> {
    CAPTURED_RESOURCES.with(|stack| stack.borrow().last().map(CapturedResources::task))
}

pub(super) fn native_executable() -> Option<Arc<dyn carrick_hal::fork_stock::ExecutableIdentity>> {
    CAPTURED_RESOURCES.with(|stack| {
        stack
            .borrow()
            .native_fs
            .as_ref()
            .and_then(|authority| authority.executable.clone())
    })
}

pub(super) fn credentials() -> Option<Arc<crate::kernel::Credentials>> {
    CAPTURED_RESOURCES
        .with(|stack| stack.borrow().last().map(CapturedResources::credentials))
        .or_else(|| {
            CAPTURED_RESOURCES.with(|stack| {
                stack
                    .borrow()
                    .native_fs
                    .as_ref()
                    .map(|authority| Arc::clone(&authority.credentials))
            })
        })
}

pub(super) fn fs_context() -> Option<Arc<crate::kernel::FsContext>> {
    CAPTURED_RESOURCES
        .with(|stack| stack.borrow().last().map(CapturedResources::fs_context))
        .or_else(|| {
            CAPTURED_RESOURCES.with(|stack| {
                stack
                    .borrow()
                    .native_fs
                    .as_ref()
                    .map(|authority| Arc::clone(&authority.fs_context))
            })
        })
}

pub(super) fn files() -> Option<Arc<crate::kernel::FileTable>> {
    RETIRING_FILE_TABLES
        .with(|stack| stack.borrow().last().cloned())
        .or_else(|| {
            CAPTURED_RESOURCES.with(|stack| stack.borrow().last().map(CapturedResources::files))
        })
}

pub(super) fn mm() -> Option<Arc<crate::kernel::Mm>> {
    CAPTURED_RESOURCES.with(|stack| stack.borrow().last().map(CapturedResources::mm))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_root_custody_observes_resource_replacement_without_host_file_scope() {
        let dispatcher = crate::dispatch::SyscallDispatcher::new();
        let context = dispatcher.capture_one_task_context().unwrap();
        let custody = HostRootResources::capture(&context);
        let old_credentials = context.resources().credentials();
        context
            .kernel()
            .update_credentials(&context, |credentials| {
                credentials.set_fsuid(carrick_abi::NsUid::new(1234));
                credentials.set_supplementary_groups(vec![carrick_abi::NsGid::new(4321)]);
                credentials.set_umask(0o027);
            })
            .unwrap();
        context
            .resources()
            .fs_context()
            .set_cwd("/live-root-cwd".into());
        let snapshot = custody.snapshot().unwrap();
        let credentials = &snapshot.filesystem.credentials;
        assert!(!Arc::ptr_eq(credentials, &old_credentials));
        assert_eq!(credentials.fsuid, carrick_abi::NsUid::new(1234));
        assert_eq!(credentials.umask, 0o027);
        assert_eq!(
            credentials.supplementary_groups_override(),
            Some([carrick_abi::NsGid::new(4321)].as_slice())
        );
        assert!(Arc::ptr_eq(
            &snapshot.filesystem.fs_context,
            &context.resources().fs_context()
        ));
        with_native_fs_scope(snapshot.filesystem(), || {
            assert!(in_native_fs_scope());
            assert!(files().is_none());
            assert!(mm().is_none());
        })
        .unwrap();
        assert!(executor_boundary_is_clear());
    }

    #[test]
    fn ordinary_scope_retains_bundles_without_cloning_each_resource() {
        let dispatcher = crate::dispatch::SyscallDispatcher::new();
        let context = dispatcher.capture_one_task_context().expect("context");
        let credentials = context.resources().credentials();
        let fs_context = context.resources().fs_context();
        let files = context.resources().files();
        let mm = context.shared().mm();
        let credentials_before = Arc::strong_count(&credentials);
        let fs_before = Arc::strong_count(&fs_context);
        let files_before = Arc::strong_count(&files);
        let mm_before = Arc::strong_count(&mm);
        let resources_before = Arc::strong_count(context.resources());
        let shared_before = Arc::strong_count(context.shared());
        let task_before = Arc::strong_count(context.task());

        // The three retained Arcs are the exact captured resource bundle,
        // shared MM bundle and task. The file table is borrowed from that
        // bundle for its lease; a warm syscall clones no bundle member.
        for scale in [1, 8, 32, 128] {
            for _ in 0..scale {
                with_captured_resources(&context, || {
                    assert_eq!(Arc::strong_count(&credentials), credentials_before);
                    assert_eq!(Arc::strong_count(&fs_context), fs_before);
                    assert_eq!(Arc::strong_count(&mm), mm_before);
                    assert_eq!(Arc::strong_count(&files), files_before);
                    assert_eq!(Arc::strong_count(context.resources()), resources_before + 1);
                    assert_eq!(Arc::strong_count(context.shared()), shared_before + 1);
                    assert_eq!(Arc::strong_count(context.task()), task_before + 1);
                    assert!(Arc::ptr_eq(&super::credentials().unwrap(), &credentials));
                    assert!(Arc::ptr_eq(&super::fs_context().unwrap(), &fs_context));
                    assert!(Arc::ptr_eq(&super::mm().unwrap(), &mm));
                });
            }
        }
    }

    #[test]
    fn retained_scope_cannot_hide_a_nested_exact_context() {
        let first = crate::dispatch::SyscallDispatcher::new();
        let first_context = first.capture_one_task_context().expect("first context");
        let second = crate::dispatch::SyscallDispatcher::new();
        let second_context = second.capture_one_task_context().expect("second context");
        let second_resources = CapturedResources::from_context(&second_context);

        with_captured_resources(&first_context, || {
            let first_credentials = credentials().expect("first credentials");
            assert!(Arc::ptr_eq(
                &first_credentials,
                &first_context.resources().credentials()
            ));
            assert_eq!(CAPTURED_RESOURCES.with(|stack| stack.borrow().len()), 1);

            with_captured_resources(&first_context, || {
                assert_eq!(CAPTURED_RESOURCES.with(|stack| stack.borrow().len()), 1);
            });

            with_resources(second_resources, || {
                let second_credentials = credentials().expect("retained credentials");
                assert!(Arc::ptr_eq(
                    &second_credentials,
                    &second_context.resources().credentials()
                ));
                with_captured_resources(&first_context, || {
                    let nested_credentials = credentials().expect("nested exact credentials");
                    assert!(Arc::ptr_eq(
                        &nested_credentials,
                        &first_context.resources().credentials()
                    ));
                });
                let restored_credentials = credentials().expect("restored retained credentials");
                assert!(Arc::ptr_eq(
                    &restored_credentials,
                    &second_context.resources().credentials()
                ));
            });

            let restored_credentials = credentials().expect("restored first credentials");
            assert!(Arc::ptr_eq(
                &restored_credentials,
                &first_context.resources().credentials()
            ));
        });
        assert!(credentials().is_none());
        assert!(ACTIVE_CONTEXT.with(|active| active.get().is_null()));
    }
}
