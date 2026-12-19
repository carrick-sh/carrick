#![cfg_attr(
    any(
        feature = "platform-linux",
        feature = "platform-freebsd",
        feature = "platform-netbsd"
    ),
    expect(
        dead_code,
        reason = "native exec service on non-macOS carriers lands in #1093 S4"
    )
)]
//! execve image loading, split out of runtime.rs (WS-F3): load_execve_image
//! (rootfs/overlay ELF + shebang + Rosetta redirect). The shebang helpers
//! (resolve_shebang, parse_shebang) and the signal-death / stop helpers live
//! in `carrick_kernel::exec_helpers` (cross-platform); they are re-exported here for
//! existing call sites.
//! Free functions reached via `use super::*`.
#[cfg(feature = "platform-macos")]
use super::*;
use crate::linux_abi::LinuxErrno;
use carrick_kernel::dispatch::SyscallDispatcher;
use carrick_kernel::exec_helpers::parse_shebang;
use carrick_mem::memory::AddressSpace;
use std::sync::Arc;

pub(crate) struct LoadedExecImage {
    pub(crate) image: AddressSpace,
    pub(crate) source: carrick_kernel::dispatch::executable_authority::ExecSource,
    pub(crate) binfmt_argv: Option<Vec<Vec<u8>>>,
}

/// An x86 CPL0 exec successor as the build maps it, and the executable it
/// was loaded from.
#[cfg(all(feature = "platform-linux", target_arch = "x86_64"))]
pub(crate) struct LoadedX86ExecImage {
    pub(crate) image: carrick_x86_cpl0_host::cpl0_boot::exec_service::X86ExecImage,
    pub(crate) source: carrick_kernel::dispatch::executable_authority::ExecSource,
}

/// The Kernel's half of the run root's ring-served exec, resolved by its
/// loader and carried by the carrier to the root's settlement (x86 CPL0
/// #2142, soft A64 #4225): what the successor's
/// `/proc/self/{exe,cmdline,environ}` report.
#[cfg_attr(not(feature = "platform-linux"), allow(dead_code))]
pub(crate) struct RingRootExecLoad {
    pub(crate) identity: carrick_kernel::kernel::exec_transaction::ExecImageIdentity,
}

/// Loader configuration retains physical services, never a task or dispatcher.
pub(crate) struct ExecLoaderCapabilities {
    clock: Arc<carrick_kernel::kernel::container::ClockDomain>,
    linux_page_size: u64,
    requires_syscall_traps: bool,
}

impl Clone for ExecLoaderCapabilities {
    fn clone(&self) -> Self {
        Self {
            clock: Arc::clone(&self.clock),
            linux_page_size: self.linux_page_size,
            requires_syscall_traps: self.requires_syscall_traps,
        }
    }
}

impl ExecLoaderCapabilities {
    pub(crate) fn capture(dispatcher: &SyscallDispatcher) -> Self {
        Self {
            clock: Arc::clone(dispatcher.container().clock()),
            linux_page_size: dispatcher.linux_page_size(),
            requires_syscall_traps: dispatcher.requires_syscall_traps(),
        }
    }
}

/// Carrier-retained physical capabilities for a ring-owned exec. The opaque id
/// is inherited by native fork; resolving it never consults a host task table.
pub(crate) struct NativeExecCapability {
    id: carrick_core_abi::service::ExecCapabilityId,
    files: carrick_kernel::dispatch::exec_files::ExecFiles,
    loader: ExecLoaderCapabilities,
    /// The run whose dispatcher serves this tree's host-file crossings
    /// (#894). Bound once at service installation; weak, because the run
    /// owns this capability.
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    run: std::sync::OnceLock<std::sync::Weak<crate::vcpu_loop::KernelState>>,
}

impl core::fmt::Debug for NativeExecCapability {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("NativeExecCapability")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl NativeExecCapability {
    pub(crate) fn id(&self) -> carrick_core_abi::service::ExecCapabilityId {
        self.id
    }

    /// Bind the run that serves this tree's host-file crossings. The first
    /// binding wins; the run is exact for the capability's whole life.
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    pub(crate) fn bind_run(&self, run: std::sync::Weak<crate::vcpu_loop::KernelState>) {
        let _ = self.run.set(run);
    }
}

/// Parse a native exec request under `authority`, run `load_image`, and
/// publish the run's calibrated vvar realtime epoch into the loaded image
/// before the carrier maps it.
fn load_native_exec_image(
    capability: &NativeExecCapability,
    authority: NativeExecAuthority,
    payload: &[u8],
    descriptor_source: impl Fn(
        [u64; 3],
        i32,
    ) -> Result<
        carrick_kernel::dispatch::executable_authority::ExecSource,
        LinuxErrno,
    >,
    load_image: impl FnOnce(
        &carrick_kernel::dispatch::exec_files::ExecFiles,
        ExecTarget<'_>,
        Vec<Vec<u8>>,
        Vec<Vec<u8>>,
    ) -> Result<LoadedExecImage, LinuxErrno>,
) -> Result<LoadedExecImage, LinuxErrno> {
    prepare_native_exec(
        capability,
        authority,
        payload,
        descriptor_source,
        |files, target, argv, env| {
            let mut loaded = load_image(files, target, argv, env)?;
            // Native adoption maps this image directly. Publish the run's
            // calibrated epoch into its private vvar before the carrier maps it.
            capability
                .loader
                .clock
                .publish_vvar_realtime_offset(&mut loaded.image)
                .map_err(|_| crate::linux_abi::LINUX_EIO)?;
            Ok(loaded)
        },
    )
}

/// `descriptor_source` selects the object behind a descriptor in the
/// caller's ring table (the table its ring owner sealed into the request):
/// `SyscallDispatcher::native_descriptor_exec_source` (#1530).
fn prepare_native_exec_image(
    capability: &NativeExecCapability,
    payload: &[u8],
    descriptor_source: impl Fn(
        [u64; 3],
        i32,
    ) -> Result<
        carrick_kernel::dispatch::executable_authority::ExecSource,
        LinuxErrno,
    >,
) -> Result<LoadedExecImage, LinuxErrno> {
    load_native_exec_image(
        capability,
        NativeExecAuthority::Sealed,
        payload,
        descriptor_source,
        |files, target, argv, env| {
            load_execve_image(&capability.loader, files, target, argv, env, false)
        },
    )
}

/// Map a Linux errno to the ring's `ServiceFailureCode` wire value.
fn service_failure_from_errno(errno: LinuxErrno) -> carrick_core_abi::service::ServiceFailureCode {
    carrick_core_abi::service::ServiceFailureCode::new(errno.get() as u32)
        .unwrap_or(carrick_core_abi::service::ServiceFailureCode::MINIMUM)
}

/// Prepared successor image, lazy ELF reservation data, and retained
/// executable identity for a native forked child's `execve`.
pub(crate) struct PreparedNativeExec {
    #[allow(dead_code)]
    // HVF builds GuestMappingPlan before finish_prepared_native_exec; non-HVF carriers read this field
    pub(crate) address_space: AddressSpace,
    pub(crate) successor: carrick_kernel::dispatch::NativeSuccessorImage,
    pub(crate) executable: std::sync::Arc<dyn carrick_hal::fork_stock::ExecutableIdentity>,
    /// The run root's exec only: its Kernel half, which the carrier carries
    /// to the root's settlement.
    #[allow(dead_code)] // HVF never serves the root's exec in the ring
    pub(crate) root: Option<RingRootExecLoad>,
}

/// Import a loaded native exec image's lazy ELF rows into `successor`'s
/// reservation root and retain its executable identity for the carrier.
fn finish_prepared_native_exec(
    dispatcher: &SyscallDispatcher,
    loaded: LoadedExecImage,
    successor: carrick_el1_abi::ReservationMm,
    root: Option<RingRootExecLoad>,
) -> Result<PreparedNativeExec, carrick_core_abi::service::ServiceFailureCode> {
    let successor = dispatcher
        .prepare_native_successor(&loaded.image, successor)
        .map_err(service_failure_from_errno)?;
    let executable = dispatcher.retain_native_executable(loaded.source);
    Ok(PreparedNativeExec {
        address_space: loaded.image,
        successor,
        executable,
        root,
    })
}

/// Prepare one native `execve` successor image for guest architecture `G`:
/// a forked child's under its sealed access, or the run root's under the
/// root's own filesystem authority, which the carrier retains (soft A64,
/// #4225; the same resolution as x86's `load_native_x86_exec`). Always
/// parses `G::elf_machine()` (independent of the host ISA), attaches `G`'s
/// vDSO and calibrated vvar epoch, imports lazy ELF rows into `successor`'s
/// reservation root, and retains the executable identity and lazy byte
/// sources for the carrier. The root's preparation also carries its Kernel
/// half ([`RingRootExecLoad`]).
#[allow(dead_code)] // HVF prepares native exec via NativeExecHostService::prepare; non-HVF GuestArch carriers call this helper
pub(crate) fn prepare_native_guest_exec<G: carrick_hal::GuestArch>(
    dispatcher: &SyscallDispatcher,
    request: carrick_core_abi::service::ServiceRequest,
    payload: &[u8],
    successor: carrick_el1_abi::ReservationMm,
) -> Result<PreparedNativeExec, carrick_core_abi::service::ServiceFailureCode> {
    let carrick_core_abi::service::ServiceOperation::Exec { capability, .. } = request.operation
    else {
        return Err(carrick_hal::native_exec::UNROUTED_EXEC);
    };
    let authority = NativeExecAuthority::for_origin(request.identity.birth.origin);
    let cap = capture_native_exec_capability(dispatcher).map_err(service_failure_from_errno)?;
    if cap.id != capability {
        return Err(carrick_hal::native_exec::UNROUTED_EXEC);
    }
    let loaded = load_native_exec_image(
        &cap,
        authority,
        payload,
        |table, fd| dispatcher.native_descriptor_exec_source(table, fd),
        |files, target, argv, env| {
            // Soft A64 does not stamp vvar for this child image. Select the
            // syscall-backed vDSO and retain `__kernel_rt_sigreturn`.
            load_guest_arch_exec_image::<G>(&cap.loader, files, target, argv, env, true)
        },
    )
    .map_err(service_failure_from_errno)?;
    let root = match authority {
        NativeExecAuthority::Sealed => None,
        NativeExecAuthority::HostRoot => Some(RingRootExecLoad {
            identity: root_exec_identity(payload, loaded.source.clone())
                .map_err(service_failure_from_errno)?,
        }),
    };
    finish_prepared_native_exec(dispatcher, loaded, successor, root)
}

/// The x86 CPL0 successor of a native child's exec: the same request,
/// resolution and checks as [`prepare_native_exec_image`], loaded as the
/// image the CPL0 build maps (#1093 S4c slice c).
#[cfg(all(feature = "platform-linux", target_arch = "x86_64"))]
pub(crate) fn prepare_native_x86_exec_image(
    capability: &NativeExecCapability,
    authority: NativeExecAuthority,
    payload: &[u8],
    descriptor_source: impl Fn(
        [u64; 3],
        i32,
    ) -> Result<
        carrick_kernel::dispatch::executable_authority::ExecSource,
        LinuxErrno,
    >,
) -> Result<LoadedX86ExecImage, LinuxErrno> {
    prepare_native_exec(
        capability,
        authority,
        payload,
        descriptor_source,
        |files, target, argv, env| {
            load_x86_exec_image(&capability.loader, files, target, argv, env)
        },
    )
}

/// The KVM CPL0 carrier's exec loader for a native exec's staged payload:
/// a fork child's (#2235) under its sealed access, the run root's (#2142)
/// under the root's own filesystem authority, which the carrier retains.
/// `origin` is the lineage the ring's authenticated service identity names.
#[cfg(all(feature = "platform-linux", target_arch = "x86_64"))]
pub(crate) fn load_native_x86_exec(
    dispatcher: &std::sync::Mutex<SyscallDispatcher>,
    origin: carrick_core_abi::service::ServiceOrigin,
    payload: &[u8],
) -> Result<carrick_x86_cpl0_host::cpl0_boot::exec_service::NativeExecLoad, LinuxErrno> {
    let dispatcher = dispatcher
        .lock()
        .map_err(|_| crate::linux_abi::LINUX_ENOSYS)?;
    let capability = capture_native_exec_capability(&dispatcher)?;
    let authority = NativeExecAuthority::for_origin(origin);
    let LoadedX86ExecImage { image, source } =
        prepare_native_x86_exec_image(&capability, authority, payload, |table, fd| {
            dispatcher.native_descriptor_exec_source(table, fd)
        })?;
    let image = image.with_executable(dispatcher.retain_native_executable(source.clone()));
    let root = match authority {
        NativeExecAuthority::Sealed => None,
        NativeExecAuthority::HostRoot => {
            Some(
                Box::new(RingRootExecLoad {
                    identity: root_exec_identity(payload, source)?,
                }) as carrick_x86_cpl0_host::cpl0_boot::exec_service::RootExecLoad,
            )
        }
    };
    Ok(carrick_x86_cpl0_host::cpl0_boot::exec_service::NativeExecLoad { image, root })
}

/// The identity the ring-served root's successor reports, as the caller
/// named it: the requested path (`/dev/fd/N` for `fexecve`) and the
/// caller's own argv and environment, before any `#!` expansion. Neither
/// ring venue (x86 CPL0, soft A64 on Linux) takes a Rosetta redirect, so
/// there are no binfmt argv.
fn root_exec_identity(
    payload: &[u8],
    source: carrick_kernel::dispatch::executable_authority::ExecSource,
) -> Result<carrick_kernel::kernel::exec_transaction::ExecImageIdentity, LinuxErrno> {
    let view = carrick_core_abi::service::ExecPayloadView::parse(payload)
        .map_err(|_| crate::linux_abi::LINUX_EINVAL)?;
    let path = core::str::from_utf8(view.path()).map_err(|_| crate::linux_abi::LINUX_EINVAL)?;
    let path = match view.call() {
        carrick_core_abi::service::ExecCall::Execveat { dirfd, flags }
            if path.is_empty() && flags & carrick_abi::LINUX_AT_EMPTY_PATH as u32 != 0 =>
        {
            format!("/dev/fd/{dirfd}")
        }
        _ => path.to_owned(),
    };
    let argv: Vec<String> = view
        .argv()
        .map(|argument| String::from_utf8_lossy(argument).into_owned())
        .collect();
    Ok(
        carrick_kernel::kernel::exec_transaction::ExecImageIdentity {
            path,
            command_line: argv.join(" "),
            argv,
            env: view.envp().map(<[u8]>::to_vec).collect(),
            source,
            binfmt_argv: None,
        },
    )
}

/// Whose filesystem authority resolves a native exec request.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub(crate) enum NativeExecAuthority {
    /// The caller's own cwd and credentials, which its ring owner sealed
    /// into the request from the caller's task row (#1392).
    Sealed,
    /// The initial host root's: the carrier retains the root's filesystem
    /// custody (#1714 option A), so its request crosses unsealed and
    /// resolves with the capability's own root context (#2142).
    HostRoot,
}

impl NativeExecAuthority {
    /// Whose authority resolves the exec of a caller of `origin`: the run
    /// root's own (`Initial`), or the caller's sealed access (`Descendant`).
    pub(crate) fn for_origin(origin: carrick_core_abi::service::ServiceOrigin) -> Self {
        match origin {
            carrick_core_abi::service::ServiceOrigin::Initial => Self::HostRoot,
            carrick_core_abi::service::ServiceOrigin::Descendant => Self::Sealed,
        }
    }
}

/// Parse a native exec request under `authority`, and hand what it names to
/// `load`.
fn prepare_native_exec<R>(
    capability: &NativeExecCapability,
    authority: NativeExecAuthority,
    payload: &[u8],
    descriptor_source: impl Fn(
        [u64; 3],
        i32,
    ) -> Result<
        carrick_kernel::dispatch::executable_authority::ExecSource,
        LinuxErrno,
    >,
    load: impl FnOnce(
        &carrick_kernel::dispatch::exec_files::ExecFiles,
        ExecTarget<'_>,
        Vec<Vec<u8>>,
        Vec<Vec<u8>>,
    ) -> Result<R, LinuxErrno>,
) -> Result<R, LinuxErrno> {
    let view = carrick_core_abi::service::ExecPayloadView::parse(payload)
        .map_err(|_| crate::linux_abi::LINUX_EINVAL)?;
    // Served exactly or left unrouted: counted ENOSYS, never a guess.
    let files = match (authority, view.access()) {
        (NativeExecAuthority::Sealed, Some(access)) => {
            // `ExecFiles` resolves from the global root; a chrooted caller's
            // exec is left unrouted until it resolves under the caller's root.
            if access.root.is_some_and(|root| root != b"/") {
                return Err(crate::linux_abi::LINUX_ENOSYS);
            }
            let cwd =
                core::str::from_utf8(access.cwd).map_err(|_| crate::linux_abi::LINUX_ENOSYS)?;
            capability.files.for_native_access(
                cwd.to_owned(),
                carrick_abi::NsUid::new(access.ids.fsuid),
                carrick_abi::NsGid::new(access.ids.fsgid),
            )
        }
        // The capability was captured from the run root's own context.
        (NativeExecAuthority::HostRoot, None) => capability.files.clone(),
        (NativeExecAuthority::Sealed, None) | (NativeExecAuthority::HostRoot, Some(_)) => {
            return Err(crate::linux_abi::LINUX_ENOSYS);
        }
    };
    let descriptor = |fd: carrick_el1_abi::ipc::fd::Fd| {
        let table = view.table().ok_or(crate::linux_abi::LINUX_ENOSYS)?;
        descriptor_source(table, fd.0)
    };
    let path = core::str::from_utf8(view.path()).map_err(|_| crate::linux_abi::LINUX_EINVAL)?;
    let path = match view.call() {
        carrick_core_abi::service::ExecCall::Execve => path.to_owned(),
        carrick_core_abi::service::ExecCall::Execveat { dirfd, flags } => {
            const VALID: u32 = carrick_abi::LINUX_AT_EMPTY_PATH as u32
                | carrick_abi::LINUX_AT_SYMLINK_NOFOLLOW as u32;
            if flags & !VALID != 0 {
                return Err(crate::linux_abi::LINUX_EINVAL);
            }
            // The capability's lookup always follows a final symlink; a
            // no-follow exec (ELOOP on a final symlink) is left unrouted
            // until the lookup can refuse one, never served as a follow.
            if flags & carrick_abi::LINUX_AT_SYMLINK_NOFOLLOW as u32 != 0 {
                return Err(crate::linux_abi::LINUX_ENOSYS);
            }
            if path.is_empty() && flags & carrick_abi::LINUX_AT_EMPTY_PATH as u32 != 0 {
                // fexecve: `dirfd` is the executable's own descriptor, in the
                // caller's ring table, and Linux runs the open file, never
                // its name. Without a sealed table it is unrouted.
                let source = descriptor(carrick_el1_abi::ipc::fd::Fd(dirfd))?;
                let argv = view.argv().map(<[u8]>::to_vec).collect();
                let env = view.envp().map(<[u8]>::to_vec).collect();
                return load(
                    &files,
                    ExecTarget::Descriptor {
                        spelling: format!("/dev/fd/{dirfd}"),
                        source,
                    },
                    argv,
                    env,
                );
            } else if path.starts_with('/') || dirfd == -100 {
                path.to_owned()
            } else {
                // Linux resolves a relative path from `dirfd`, a descriptor
                // this capability does not hold: unrouted, never EBADF.
                return Err(crate::linux_abi::LINUX_ENOSYS);
            }
        }
    };
    let argv = view.argv().map(<[u8]>::to_vec).collect();
    let env = view.envp().map(<[u8]>::to_vec).collect();
    load(
        &files,
        ExecTarget::NativePath {
            path: &path,
            descriptor: &descriptor,
        },
        argv,
        env,
    )
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
struct NativePreparedExecImage {
    _request: carrick_core_abi::service::ServiceIdentity,
    plan: carrick_vmm_hvf::trap::GuestMappingPlan,
    successor: carrick_kernel::dispatch::NativeSuccessorImage,
    executable: std::sync::Arc<dyn carrick_hal::fork_stock::ExecutableIdentity>,
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
impl core::fmt::Debug for NativePreparedExecImage {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("NativePreparedExecImage")
            .field("request", &self._request)
            .field("entry", &self.plan.entry)
            .finish_non_exhaustive()
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
impl carrick_hal::native_exec::NativeExecPreparation<carrick_vmm_hvf::trap::GuestMappingPlan>
    for NativePreparedExecImage
{
    fn into_parts(
        self: Box<Self>,
    ) -> carrick_hal::native_exec::NativeExecParts<carrick_vmm_hvf::trap::GuestMappingPlan> {
        carrick_hal::native_exec::NativeExecParts {
            plan: self.plan,
            lazy_regions: self.successor.lazy_regions,
            sources: self.successor.sources,
            executable: self.executable,
        }
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
impl carrick_hal::native_exec::NativeExecHostService<carrick_vmm_hvf::trap::GuestMappingPlan>
    for NativeExecCapability
{
    fn prepare(
        &self,
        request: carrick_core_abi::service::ServiceRequest,
        payload: &[u8],
        successor: carrick_el1_abi::ReservationMm,
    ) -> Result<
        Box<
            dyn carrick_hal::native_exec::NativeExecPreparation<
                    carrick_vmm_hvf::trap::GuestMappingPlan,
                >,
        >,
        carrick_core_abi::service::ServiceFailureCode,
    > {
        let run = self
            .run
            .get()
            .and_then(std::sync::Weak::upgrade)
            .ok_or_else(|| service_failure_from_errno(crate::linux_abi::LINUX_ENOSYS))?;
        let loaded = prepare_native_exec_image(self, payload, |table, fd| {
            run.dispatcher.native_descriptor_exec_source(table, fd)
        })
        .map_err(service_failure_from_errno)?;
        let plan = carrick_vmm_hvf::trap::GuestMappingPlan::from_address_space(&loaded.image)
            .map_err(|_| service_failure_from_errno(crate::linux_abi::LINUX_ENOMEM))?;
        // The successor's ELF images become its own root's lazy nodes; the
        // carrier maps only what the root records as opaque. HVF's run root
        // execs through the host (`RootExec::HostForward`), so no ring root
        // exec load rides this preparation.
        let prepared = finish_prepared_native_exec(&run.dispatcher, loaded, successor, None)?;
        Ok(Box::new(NativePreparedExecImage {
            executable: prepared.executable,
            _request: request.identity,
            plan,
            successor: prepared.successor,
        }))
    }

    fn serve_host_file(
        &self,
        request: carrick_core_abi::service::ServiceRequest,
        record: &mut [u8],
        executable: Option<std::sync::Arc<dyn carrick_hal::fork_stock::ExecutableIdentity>>,
    ) -> Result<
        carrick_hal::fork_stock::NativeHostFileReply,
        carrick_hal::fork_stock::NativeHostFileRefused,
    > {
        // The request identity was authenticated by the service cell; the
        // record names the caller's own ring table, pinned at service time.
        // A call that would block waits on the requesting member's own
        // host-readiness queue.
        let run = self
            .run
            .get()
            .and_then(std::sync::Weak::upgrade)
            .ok_or(carrick_hal::fork_stock::NativeHostFileRefused)?;
        run.dispatcher
            .serve_native_host_file_for(record, executable, request.identity.birth.record)
            .map(carrick_kernel::dispatch::native_files::NativeHostFileServed::into_reply)
            .map_err(|_| carrick_hal::fork_stock::NativeHostFileRefused)
    }

    /// Retain the root's current object for its new child's MM custody.
    fn root_executable_seed(
        &self,
    ) -> Option<std::sync::Arc<dyn carrick_hal::fork_stock::ExecutableIdentity>> {
        self.run
            .get()
            .and_then(std::sync::Weak::upgrade)?
            .dispatcher
            .root_executable_seed()
    }

    /// The host-served root's live cwd and root, read once for a child the
    /// stopped root is forking (#1392). The child's ring row owns the copy.
    fn root_fork_seed(&self, record: &mut carrick_core_abi::service::RootForkSeed) -> bool {
        let Some(run) = self.run.get().and_then(std::sync::Weak::upgrade) else {
            return false;
        };
        let Ok(root) = run.dispatcher.capture_one_task_context() else {
            return false;
        };
        carrick_kernel::dispatch::resources::HostRootResources::capture(&root).seed_fork(record)
    }
}

pub(crate) fn capture_native_exec_capability(
    dispatcher: &SyscallDispatcher,
) -> Result<NativeExecCapability, LinuxErrno> {
    let context = dispatcher
        .capture_one_task_context()
        .map_err(|_| crate::linux_abi::LINUX_ESRCH)?;
    let id = carrick_kernel::dispatch::exec_files::native_exec_capability(&context);
    Ok(NativeExecCapability {
        id,
        files: dispatcher.capture_exec_files(&context)?,
        loader: ExecLoaderCapabilities::capture(dispatcher),
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        run: std::sync::OnceLock::new(),
    })
}

fn host_io_errno(error: std::io::Error) -> LinuxErrno {
    error
        .raw_os_error()
        .map(carrick_kernel::host_to_linux_errno)
        .unwrap_or(crate::linux_abi::LINUX_EIO)
}

fn exec_source_errno(
    error: carrick_kernel::dispatch::executable_authority::ExecSourceError,
) -> LinuxErrno {
    match error {
        carrick_kernel::dispatch::executable_authority::ExecSourceError::Linux(errno) => errno,
        carrick_kernel::dispatch::executable_authority::ExecSourceError::Host(error) => {
            host_io_errno(error)
        }
    }
}

fn is_aarch64_elf_head(bytes: &[u8]) -> bool {
    const EI_DATA: usize = 5;
    const E_MACHINE: usize = 18;
    bytes.get(..4) == Some(b"\x7fELF")
        && bytes.get(EI_DATA) == Some(&1) // ELFDATA2LSB
        && bytes
            .get(E_MACHINE..E_MACHINE + 2)
            .is_some_and(|machine| u16::from_le_bytes([machine[0], machine[1]]) == 183)
}

/// Inspect the exact source selected for this exec. The shebang decision and
/// direct-ELF cache classification must use the same bounded file snapshot.
fn inspect_exec_head(
    read_head: impl FnOnce(usize) -> std::io::Result<Vec<u8>>,
) -> std::io::Result<(Vec<u8>, bool)> {
    let head = read_head(256)?;
    let direct_aarch64 = is_aarch64_elf_head(&head);
    Ok((head, direct_aarch64))
}

#[cfg(feature = "platform-macos")]
fn finalize_hvf_exec_base(
    loader: &ExecLoaderCapabilities,
    raw: AddressSpace,
    needs_at_base: bool,
    vdso_enabled: bool,
    requires_syscall_traps: bool,
) -> Result<AddressSpace, LinuxErrno> {
    use crate::linux_abi::{LINUX_ENOENT, LINUX_ENOEXEC};

    let requires_syscall_traps = requires_syscall_traps || loader.requires_syscall_traps;
    let mut staged = raw.with_vdso_auxv(vdso_enabled);
    if needs_at_base {
        staged = staged.with_auxv_base(ROSETTA_AT_BASE_PLACEHOLDER);
    }
    let staged = crate::hvpatch::prepare_exec_image(staged).map_err(|_| LINUX_ENOEXEC)?;
    use carrick_hal::GuestArch as _;
    type HvfArch = <crate::trap::HvfTrapEngine as carrick_hal::ThreadedEngine>::Arch;
    staged
        .with_el0_trampoline_bytes(HvfArch::entry_trampoline_bytes())
        .and_then(|image| with_hvf_syscall_mailbox(image, requires_syscall_traps))
        .and_then(|address_space| address_space.with_hvpatch_stage1_page_tables())
        .and_then(|image| {
            with_optional_vdso_for_clock_with_visibility::<HvfArch>(
                image,
                &loader.clock,
                requires_syscall_traps,
            )
        })
        .map_err(|_| LINUX_ENOENT)
}

/// The architecture whose guests this build runs natively. macOS/HVF hosts are
/// AArch64 and reach x86_64 guests only through Rosetta; an x86_64 host runs
/// them natively through the shared `carrick-x86` engine.
#[cfg(target_arch = "x86_64")]
#[cfg(any(
    feature = "platform-linux",
    feature = "platform-freebsd",
    feature = "platform-netbsd"
))]
type NativeGuestArch = carrick_hal::x8664_arch::X8664GuestArch;
#[cfg(not(target_arch = "x86_64"))]
#[cfg(any(
    feature = "platform-linux",
    feature = "platform-freebsd",
    feature = "platform-netbsd"
))]
type NativeGuestArch = carrick_hal::aarch64_arch::Aarch64GuestArch;

/// A native guest's base image off macOS: the ELF machine this build's guests
/// execute, which the loader would otherwise default to AArch64.
#[cfg(any(
    feature = "platform-linux",
    feature = "platform-freebsd",
    feature = "platform-netbsd"
))]
fn native_guest_elf_machine() -> u16 {
    use carrick_hal::GuestArch as _;
    NativeGuestArch::elf_machine()
}

/// Load a non-HVF guest's exec image for guest architecture `G`: resolves the
/// target, parses `G::elf_machine()` (and any interpreter through the same
/// filesystem capability), attaches `G`'s vDSO, and builds the initial Linux
/// stack. Page tables, trampolines and the syscall mailbox belong to the engine
/// that boots the image, so exec adds nothing else.
#[allow(dead_code)] // HVF uses finalize_hvf_exec_base; non-HVF GuestArch carriers call this helper
fn load_guest_arch_exec_image<'a, G: carrick_hal::GuestArch>(
    loader: &ExecLoaderCapabilities,
    files: &carrick_kernel::dispatch::exec_files::ExecFiles,
    target: impl Into<ExecTarget<'a>>,
    argv: Vec<Vec<u8>>,
    env: Vec<Vec<u8>>,
    requires_syscall_traps: bool,
) -> Result<LoadedExecImage, LinuxErrno> {
    let ResolvedExecTarget {
        path,
        execfn,
        descriptor,
        argv,
        source,
        direct_aarch64: _,
    } = resolve_exec_target(files, target, argv)?;
    let acquire_source = |path: &str| acquire_filesystem_exec_source(files, path);
    let raw_bytes = source.read_all().map_err(host_io_errno)?;
    let raw = AddressSpace::load_elf_bytes_with_reader_for(
        &raw_bytes,
        &|interpreter| acquire_source(interpreter).ok()?.read_all().ok(),
        G::elf_machine(),
    )
    .map_err(carrick_kernel::exec_helpers::exec_image_errno)?
    .with_main_file_path(path.clone());
    let enoent = crate::linux_abi::LINUX_ENOENT;
    let base = carrick_kernel::vdso_policy::with_vmm_vdso_for_clock::<G>(
        raw,
        &loader.clock,
        requires_syscall_traps || loader.requires_syscall_traps,
    )
    .map_err(|_| enoent)?;
    let image = base
        .with_linux_initial_stack_execfn_page_size(
            argv,
            env,
            if descriptor {
                execfn.as_bytes()
            } else {
                path.as_bytes()
            },
            loader.linux_page_size,
        )
        .map_err(|_| enoent)?;
    Ok(LoadedExecImage {
        image,
        source,
        binfmt_argv: None,
    })
}

/// What an exec runs.
pub(crate) enum ExecTarget<'a> {
    /// A path the caller named, resolved under its access.
    Path(&'a str),
    /// A native caller's path can resolve through its sealed ring table.
    NativePath {
        path: &'a str,
        descriptor: &'a carrick_kernel::dispatch::exec_files::NativeExecFdService<'a>,
    },
    /// An open descriptor's own object (`execveat(fd, "", AT_EMPTY_PATH)`,
    /// #1530). Linux runs the open file, never its name: nothing may
    /// re-resolve it by path. `spelling` is the guest-visible program name,
    /// `/dev/fd/N` (Linux's `bprm->filename`).
    Descriptor {
        spelling: String,
        source: carrick_kernel::dispatch::executable_authority::ExecSource,
    },
}

impl<'a> From<&'a str> for ExecTarget<'a> {
    fn from(path: &'a str) -> Self {
        Self::Path(path)
    }
}

impl<'a> From<&'a String> for ExecTarget<'a> {
    fn from(path: &'a String) -> Self {
        Self::Path(path)
    }
}

/// An exec target once resolved: the final image source after any `#!`
/// chain, the argv that chain built, and the names the image carries.
struct ResolvedExecTarget {
    /// The final image's path: the last interpreter of a `#!` chain.
    path: String,
    /// The path the caller named (`/dev/fd/N` for a descriptor), which a
    /// descriptor's image carries as AT_EXECFN.
    execfn: String,
    descriptor: bool,
    argv: Vec<Vec<u8>>,
    source: carrick_kernel::dispatch::executable_authority::ExecSource,
    /// The final source is a direct little-endian AArch64 ELF.
    direct_aarch64: bool,
}

/// Acquire an exec image source under `files`. The bare-run host-file
/// fallback is the HVF embedding's physical file service. Other carriers
/// supply none until their host-file venue serves exec (#1093 S4): the
/// retained filesystem alone resolves the image. This is the ONE place the
/// runtime opens a host file for exec (one authority owner): a native exec
/// that also reaches the caller's descriptor table passes `native`.
fn acquire_exec_source(
    files: &carrick_kernel::dispatch::exec_files::ExecFiles,
    path: &str,
    native: Option<&carrick_kernel::dispatch::exec_files::NativeExecFdService<'_>>,
) -> Result<
    carrick_kernel::dispatch::exec_files::ExecPathSource,
    carrick_kernel::dispatch::executable_authority::ExecSourceError,
> {
    use carrick_kernel::dispatch::exec_files::ExecPathSource;
    #[cfg(feature = "platform-macos")]
    {
        let open = |path: &str| std::fs::File::open(path);
        match native {
            Some(descriptor) => files.acquire_native_path(path, Some(&open), descriptor),
            None => files
                .acquire_with_host_file_service(path, &open)
                .map(ExecPathSource::Filesystem),
        }
    }
    #[cfg(any(
        feature = "platform-linux",
        feature = "platform-freebsd",
        feature = "platform-netbsd"
    ))]
    {
        match native {
            Some(descriptor) => files.acquire_native_path(path, None, descriptor),
            None => files.acquire(path).map(ExecPathSource::Filesystem),
        }
    }
}

/// A pathname exec source (no descriptor table): the filesystem source.
fn acquire_filesystem_exec_source(
    files: &carrick_kernel::dispatch::exec_files::ExecFiles,
    path: &str,
) -> Result<
    carrick_kernel::dispatch::executable_authority::ExecSource,
    carrick_kernel::dispatch::executable_authority::ExecSourceError,
> {
    use carrick_kernel::dispatch::exec_files::ExecPathSource;
    match acquire_exec_source(files, path, None)? {
        ExecPathSource::Filesystem(source) | ExecPathSource::NativeDescriptor(source) => Ok(source),
    }
}

/// Resolve what an exec runs, as Linux does before it reads the image:
/// the target's resolution and execute permission, FAN_OPEN_EXEC, and up
/// to four `#!` interpreters. Every exec loader starts here.
fn resolve_exec_target<'a>(
    files: &carrick_kernel::dispatch::exec_files::ExecFiles,
    target: impl Into<ExecTarget<'a>>,
    argv: Vec<Vec<u8>>,
) -> Result<ResolvedExecTarget, LinuxErrno> {
    // Absolutize a RELATIVE execve target against the guest cwd before any
    // layer lookup (Linux resolves `execve("b/foo")` against the caller's cwd;
    // carrick's layers key on absolute guest paths). See `resolve_exec_path`.
    // Validate the target the way the kernel does BEFORE reading the image:
    // resolution errnos (ENOENT/ENOTDIR/ELOOP/ENAMETOOLONG/EACCES) plus execute
    // permission on the final file. Done on the ABSOLUTIZED path before shebang
    // resolution so a non-executable `#!` script is EACCES, not a followed
    // interpreter (execve03/execve02). Then resolve any `#!` shebang script to
    // its interpreter (shared with the initial entrypoint load via
    // `resolve_shebang`).
    let acquire_source = |path: &str| acquire_filesystem_exec_source(files, path);
    let (abs_path, named_source, descriptor) = match target.into() {
        ExecTarget::Path(path) => (
            files.resolve_path(path),
            acquire_source(path).map_err(exec_source_errno)?,
            false,
        ),
        ExecTarget::NativePath { path, descriptor } => {
            use carrick_kernel::dispatch::exec_files::ExecPathSource;
            let source =
                acquire_exec_source(files, path, Some(descriptor)).map_err(exec_source_errno)?;
            let (source, descriptor) = match source {
                ExecPathSource::Filesystem(source) => (source, false),
                ExecPathSource::NativeDescriptor(source) => (source, true),
            };
            (files.resolve_path(path), source, descriptor)
        }
        ExecTarget::Descriptor { spelling, source } => (spelling, source, true),
    };
    let argv = if argv.is_empty() {
        vec![abs_path.as_bytes().to_vec()]
    } else {
        argv
    };
    files.check_source(&named_source)?;
    // fanotify FAN_OPEN_EXEC, emitted after validation so a failed execve
    // generates nothing — the event means "this image is being executed", and
    // an ENOENT/EACCES target never is. Placed before shebang resolution so
    // `abs_path` is still the file the guest actually named.
    files.notify_exec(&abs_path);
    // The executed file's own path names the image (`/proc/self/exe`); for a
    // descriptor that is the object's path, never a lookup of the spelling.
    let execfn = abs_path.clone();
    let named_target = if descriptor {
        named_source.resolved_path().to_owned()
    } else {
        abs_path
    };
    let mut path = named_target.clone();
    let mut argv = argv;
    let mut source = named_source;
    let mut direct_aarch64 = false;
    let mut final_source_inspected = false;
    for _ in 0..4 {
        let (head, eligible) =
            inspect_exec_head(|max| source.read_head(max)).map_err(host_io_errno)?;
        direct_aarch64 = eligible;
        final_source_inspected = true;
        if !head.starts_with(b"#!") {
            break;
        }
        // A native descriptor script requires the interpreter to reopen it
        // through the caller's descriptor table. That open is unrouted
        // (#1537). Keep the predecessor until the interpreter can do so.
        if descriptor {
            return Err(crate::linux_abi::LINUX_ENOSYS);
        }
        let Some((interpreter, optional_argument)) = parse_shebang(&head) else {
            return Err(crate::linux_abi::LINUX_ENOENT);
        };
        let mut next_argv = Vec::with_capacity(argv.len() + 3);
        next_argv.push(interpreter.clone().into_bytes());
        if let Some(argument) = optional_argument {
            next_argv.push(argument.into_bytes());
        }
        next_argv.push(path.into_bytes());
        next_argv.extend(argv.into_iter().skip(1));
        path = interpreter;
        argv = next_argv;
        source = acquire_source(&path).map_err(exec_source_errno)?;
        files.check_source(&source)?;
        final_source_inspected = false;
    }
    // A fourth shebang replacement exhausts the loop after acquiring its
    // interpreter. It has no preceding head snapshot to reuse.
    if !final_source_inspected {
        direct_aarch64 = source
            .read_head(20)
            .ok()
            .is_some_and(|head| is_aarch64_elf_head(&head));
    }
    // Executing a `#!` script also opens its INTERPRETER for execution, and
    // Linux reports that as a second FAN_OPEN_EXEC. Skip it for a plain binary,
    // where `resolve_shebang` hands back the same path it was given.
    if path != named_target {
        files.notify_exec(&path);
    }
    Ok(ResolvedExecTarget {
        path,
        execfn,
        descriptor,
        argv,
        source,
        direct_aarch64,
    })
}

pub(crate) fn load_execve_image<'a>(
    loader: &ExecLoaderCapabilities,
    files: &carrick_kernel::dispatch::exec_files::ExecFiles,
    // A path to resolve, or an open descriptor's own object (`fexecve`).
    target: impl Into<ExecTarget<'a>>,
    // argv/env are opaque BYTE strings (Linux ABI), not UTF-8. `path` is a
    // String (resolved against the String/Path fs layer); argv[0] / shebang
    // interpreters are pushed as their UTF-8 bytes.
    argv: Vec<Vec<u8>>,
    env: Vec<Vec<u8>>,
    requires_syscall_traps: bool,
) -> Result<LoadedExecImage, LinuxErrno> {
    #[cfg(any(
        feature = "platform-linux",
        feature = "platform-freebsd",
        feature = "platform-netbsd"
    ))]
    {
        // Non-HVF guests run natively through the shared GuestArch loader: no
        // Rosetta redirect (binfmt translation is the AArch64 host's route to
        // x86) and no HVPatch image cache, whose key is an AArch64 HVF property.
        load_guest_arch_exec_image::<NativeGuestArch>(
            loader,
            files,
            target,
            argv,
            env,
            requires_syscall_traps,
        )
    }
    #[cfg(feature = "platform-macos")]
    {
        use crate::linux_abi::LINUX_ENOENT;
        let ResolvedExecTarget {
            path,
            execfn,
            descriptor,
            argv,
            source,
            direct_aarch64,
        } = resolve_exec_target(files, target, argv)?;
        let acquire_source = |path: &str| acquire_filesystem_exec_source(files, path);

        // Read the main binary AND resolve its interpreter OVERLAY-FIRST via
        // the retained file capabilities, so execve works for guest-created/overlay binaries
        // (downloaded/extracted ELF, /tmp/p, dpkg-unpacked binary) and needs no
        // in-memory rootfs layer (which `--fs host` drops after seeding). The
        // host-fs fallback (reading the literal absolute path straight off the
        // host) is ON only for a bare RunElf boot; a container run keeps it OFF so
        // an execve target absent from the container fs ENOENTs instead of escaping
        // to the matching HOST binary. The filesystem capability retains that fallback policy.
        let requires_syscall_traps = requires_syscall_traps || loader.requires_syscall_traps;
        let mut binfmt_argv = None;
        let vdso_enabled = vdso_enabled_for_debug();
        // The cache is deliberately limited to direct little-endian AArch64 ELFs.
        // Rosetta redirects rewrite argv and carry target-specific AT_BASE state;
        // mutable/foreign images stay on the uncached path below.
        let cache_key = direct_aarch64
            .then(|| {
                source.hvpatch_cache_key(
                    loader.linux_page_size,
                    vdso_enabled,
                    requires_syscall_traps,
                    false,
                )
            })
            .flatten();
        let (base, argv) = if cache_key.is_some() {
            let base = files.with_cache(cache_key, || {
                let raw_bytes = source.read_all().map_err(host_io_errno)?;
                let raw = AddressSpace::load_elf_bytes_with_reader(&raw_bytes, &|interpreter| {
                    acquire_source(interpreter).ok()?.read_all().ok()
                })
                .map_err(carrick_kernel::exec_helpers::exec_image_errno)?
                .with_main_file_path(path.clone());
                finalize_hvf_exec_base(loader, raw, false, vdso_enabled, requires_syscall_traps)
            })?;
            (base, argv)
        } else {
            let raw_bytes = source.read_all().map_err(host_io_errno)?;
            // Redirect x86_64 binaries through Rosetta 2 (binfmt_misc-style), so a
            // later guest exec remains translated rather than being parsed as arm64.
            let mut needs_at_base = false;
            let (raw_bytes, argv) = match maybe_redirect_to_rosetta(&path, &raw_bytes, &argv) {
                None => (raw_bytes, argv),
                Some(Ok(redirect)) => {
                    needs_at_base = redirect.target_is_dynamic;
                    binfmt_argv = Some(redirect.argv.clone());
                    (redirect.interpreter_bytes, redirect.argv)
                }
                Some(Err(errno)) => return Err(errno),
            };
            let raw = AddressSpace::load_elf_bytes_with_reader(&raw_bytes, &|interpreter| {
                acquire_source(interpreter).ok()?.read_all().ok()
            })
            .map_err(carrick_kernel::exec_helpers::exec_image_errno)?
            .with_main_file_path(path.clone());
            (
                finalize_hvf_exec_base(
                    loader,
                    raw,
                    needs_at_base,
                    vdso_enabled,
                    requires_syscall_traps,
                )?,
                argv,
            )
        };
        let linux_page_size = loader.linux_page_size;
        let image = base
            .with_linux_initial_stack_execfn_page_size(
                argv,
                env,
                if descriptor {
                    execfn.as_bytes()
                } else {
                    path.as_bytes()
                },
                linux_page_size,
            )
            .map_err(|_| LINUX_ENOENT)?;
        Ok(LoadedExecImage {
            image,
            source,
            binfmt_argv,
        })
    }
}

/// Load the successor of an exec on the x86 CPL0 carrier: resolved like
/// every exec ([`resolve_exec_target`]), checked as Linux checks it (E2BIG
/// for the arguments a `#!` chain left, before the image), and parsed by
/// the boot loader's own `ElfProgram`, its interpreter read through the
/// same capability. The image is mapped by the CPL0 build, which also
/// writes its stack, so nothing here builds an address space.
#[cfg(all(feature = "platform-linux", target_arch = "x86_64"))]
pub(crate) fn load_x86_exec_image<'a>(
    loader: &ExecLoaderCapabilities,
    files: &carrick_kernel::dispatch::exec_files::ExecFiles,
    target: impl Into<ExecTarget<'a>>,
    argv: Vec<Vec<u8>>,
    env: Vec<Vec<u8>>,
) -> Result<LoadedX86ExecImage, LinuxErrno> {
    use carrick_x86_cpl0_host::cpl0_boot::exec_service::X86ExecImage;
    // No vDSO or trap policy reaches an image the CPL0 build maps.
    let _ = loader;
    let ResolvedExecTarget { argv, source, .. } = resolve_exec_target(files, target, argv)?;
    // Linux counts the strings a `#!` chain left before it looks at the
    // image (E2BIG ahead of ENOEXEC).
    X86ExecImage::check_arguments(&argv, &env)?;
    let bytes = source.read_all().map_err(host_io_errno)?;
    let program = carrick_mem::elf::ElfProgram::load(&bytes, native_guest_elf_machine(), &|path| {
        acquire_filesystem_exec_source(files, path)
            .ok()?
            .read_all()
            .ok()
    })
    .map_err(|error| {
        carrick_kernel::exec_helpers::exec_image_errno(carrick_mem::memory::AddressSpaceError::Elf(
            error,
        ))
    })?;
    Ok(LoadedX86ExecImage {
        image: X86ExecImage::from_program(&program, argv, env)?,
        source,
    })
}

// Shebang resolution and the signal-death / stop helpers live in the
// cross-platform `exec_helpers` module. Re-export them here so the vcpu_loop
// macOS import (`use crate::runtime::exec::{…}`) resolves without change.
#[cfg(feature = "platform-macos")]
pub(crate) use carrick_kernel::exec_helpers::{forked_child_die_by_signal, stop_by_signal};

#[cfg(all(test, feature = "platform-linux", target_arch = "x86_64"))]
pub(crate) use tests::static_x86_successor;

#[cfg(test)]
mod tests {
    use super::*;
    use carrick_guest_mem::GuestMemory as _;

    #[cfg(feature = "platform-linux")]
    const EM_X86_64: u16 = 62;
    const EM_AARCH64: u16 = 183;

    /// A static ET_EXEC with one R+X PT_LOAD at 0x400000 holding `code`.
    fn synthetic_exec(machine: u16, code: [u8; 4]) -> Vec<u8> {
        const ET_EXEC: u16 = 2;
        const PT_LOAD: u32 = 1;
        let mut elf = vec![0_u8; 0x1004];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2;
        elf[5] = 1;
        elf[6] = 1;
        elf[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
        elf[18..20].copy_from_slice(&machine.to_le_bytes());
        elf[20..24].copy_from_slice(&1_u32.to_le_bytes());
        elf[24..32].copy_from_slice(&0x400000_u64.to_le_bytes());
        elf[32..40].copy_from_slice(&64_u64.to_le_bytes());
        elf[52..54].copy_from_slice(&64_u16.to_le_bytes());
        elf[54..56].copy_from_slice(&56_u16.to_le_bytes());
        elf[56..58].copy_from_slice(&1_u16.to_le_bytes());
        let ph = 64;
        elf[ph..ph + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
        elf[ph + 4..ph + 8].copy_from_slice(&5_u32.to_le_bytes());
        elf[ph + 8..ph + 16].copy_from_slice(&0x1000_u64.to_le_bytes());
        elf[ph + 16..ph + 24].copy_from_slice(&0x400000_u64.to_le_bytes());
        elf[ph + 32..ph + 40].copy_from_slice(&4_u64.to_le_bytes());
        elf[ph + 40..ph + 48].copy_from_slice(&0x1000_u64.to_le_bytes());
        elf[ph + 48..ph + 56].copy_from_slice(&0x1000_u64.to_le_bytes());
        elf[0x1000..0x1004].copy_from_slice(&code);
        elf
    }

    #[cfg(feature = "platform-macos")]
    fn synthetic_aarch64_exec() -> Vec<u8> {
        synthetic_exec(EM_AARCH64, 0xd503_201f_u32.to_le_bytes())
    }

    fn read_image_u64(image: &AddressSpace, address: u64) -> u64 {
        u64::from_le_bytes(
            image
                .read_bytes(address, 8)
                .expect("stack word")
                .try_into()
                .expect("u64 stack word"),
        )
    }

    fn read_image_c_string(image: &AddressSpace, address: u64) -> Vec<u8> {
        let mut bytes = Vec::new();
        let mut cursor = address;
        loop {
            let byte = image.read_bytes(cursor, 1).expect("stack string byte")[0];
            if byte == 0 {
                return bytes;
            }
            bytes.push(byte);
            cursor += 1;
        }
    }

    fn execfn(image: &AddressSpace) -> Vec<u8> {
        const AT_EXECFN: u64 = 31;
        let mut cursor = image.initial_stack_pointer().expect("initial stack") + 32;
        loop {
            let tag = read_image_u64(image, cursor);
            let value = read_image_u64(image, cursor + 8);
            if tag == AT_EXECFN {
                return read_image_c_string(image, value);
            }
            assert_ne!(tag, 0, "AT_EXECFN missing from initial stack");
            cursor += 16;
        }
    }

    #[cfg(feature = "platform-macos")]
    #[test]
    fn exec_normalizes_dot_slashes_and_dotdot_in_guest_visible_names() {
        use std::os::unix::fs::PermissionsExt as _;

        let directory = tempfile::tempdir().unwrap();
        let executable = directory.path().join("image");
        std::fs::write(&executable, synthetic_aarch64_exec()).unwrap();
        std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::create_dir(directory.path().join("sub")).unwrap();
        let expected = executable.to_string_lossy().into_owned();
        let spellings = [
            directory
                .path()
                .join("./image")
                .to_string_lossy()
                .into_owned(),
            format!("{}//image", directory.path().display()),
            directory
                .path()
                .join("sub/../image")
                .to_string_lossy()
                .into_owned(),
        ];
        let dispatcher = SyscallDispatcher::new();
        let context = dispatcher.capture_one_task_context().unwrap();
        let files = dispatcher.capture_exec_files(&context).unwrap();
        let loader = ExecLoaderCapabilities::capture(&dispatcher);

        for spelling in spellings {
            let loaded = load_execve_image(&loader, &files, &spelling, vec![], vec![], false)
                .expect("load spelled executable");
            let sp = loaded.image.initial_stack_pointer().expect("initial stack");
            let argv0 = read_image_u64(&loaded.image, sp + 8);
            assert_eq!(
                read_image_c_string(&loaded.image, argv0),
                expected.as_bytes()
            );
            assert_eq!(execfn(&loaded.image), expected.as_bytes());
            let mappings: Vec<_> = loaded
                .image
                .file_mappings()
                .iter()
                .filter(|mapping| mapping.start == 0x400000)
                .collect();
            assert!(
                !mappings.is_empty() && mappings.iter().all(|mapping| mapping.path == expected),
                "main mappings did not use normalized name for {spelling}"
            );
        }
    }

    #[cfg(all(feature = "platform-macos", feature = "syscall-shim"))]
    struct ContinueInterceptor;

    #[cfg(all(feature = "platform-macos", feature = "syscall-shim"))]
    impl carrick_kernel::observe::SyscallInterceptor for ContinueInterceptor {
        fn intercept(
            &self,
            _process: &carrick_kernel::observe::ProcessInfo<'_>,
            _call: &carrick_kernel::observe::InterceptedSyscall<'_>,
        ) -> carrick_kernel::observe::InterceptAction {
            carrick_kernel::observe::InterceptAction::Continue
        }
    }

    #[cfg(all(feature = "platform-macos", feature = "syscall-shim"))]
    fn synthetic_exec_image() -> AddressSpace {
        let permissions = carrick_mem::elf::SegmentPerms {
            read: true,
            write: false,
            execute: true,
        };
        AddressSpace::from_segments(
            0x0040_0000,
            [(
                0x0040_0000,
                permissions,
                0xd503_201f_u32.to_le_bytes().to_vec(),
                0x4000,
            )],
        )
        .expect("synthetic exec image")
    }

    #[cfg(all(feature = "platform-macos", feature = "syscall-shim"))]
    fn image_region(image: &AddressSpace, start: u64) -> &[u8] {
        image
            .regions()
            .iter()
            .find(|region| region.start == start)
            .expect("required exec image region")
            .bytes()
    }

    #[cfg(all(feature = "platform-macos", feature = "syscall-shim"))]
    #[test]
    fn interceptor_exec_image_preserves_closed_identity_page() {
        let mut dispatcher = SyscallDispatcher::new();
        dispatcher.install_interceptor(std::sync::Arc::new(ContinueInterceptor));

        let mut image = finalize_hvf_exec_base(
            &ExecLoaderCapabilities::capture(&dispatcher),
            synthetic_exec_image(),
            false,
            true,
            false,
        )
        .expect("interceptor-bearing exec image");
        let context = dispatcher
            .capture_one_task_context()
            .expect("exec task context");
        carrick_kernel::kernel::identity_page::stamp_identity_page(
            &mut image,
            &dispatcher,
            &context,
        )
        .expect("closed exec identity page remains stampable");

        let identity = image_region(&image, carrick_mem::memory::LINUX_IDENTITY_PAGE_BASE);
        let gate = usize::try_from(carrick_mem::memory::IDENTITY_OFF_SHIM_ENABLED)
            .expect("identity gate offset");
        assert_eq!(&identity[gate..gate + 4], &0_u32.to_le_bytes());
        let vdso = image_region(&image, carrick_mem::vdso::LINUX_VDSO_BASE);
        let no_fastpaths = carrick_mem::vdso::vdso_image_bytes_without_fastpaths();
        assert_eq!(&vdso[..no_fastpaths.len()], no_fastpaths.as_slice());
    }

    #[cfg(all(feature = "platform-macos", feature = "syscall-shim"))]
    #[test]
    fn unrestricted_exec_image_preserves_fastpaths() {
        use carrick_hal::GuestArch as _;

        type HvfArch = <crate::trap::HvfTrapEngine as carrick_hal::ThreadedEngine>::Arch;
        let image = finalize_hvf_exec_base(
            &ExecLoaderCapabilities::capture(&SyscallDispatcher::new()),
            synthetic_exec_image(),
            false,
            true,
            false,
        )
        .expect("unrestricted exec image");

        image_region(&image, carrick_mem::memory::LINUX_IDENTITY_PAGE_BASE);
        let vdso = image_region(&image, carrick_mem::vdso::LINUX_VDSO_BASE);
        assert_eq!(&vdso[..HvfArch::vdso_bytes().len()], HvfArch::vdso_bytes());
    }

    #[test]
    fn cache_classifier_accepts_only_little_endian_aarch64_elf() {
        let mut head = [0_u8; 20];
        head[..4].copy_from_slice(b"\x7fELF");
        head[5] = 1;
        head[18..20].copy_from_slice(&183_u16.to_le_bytes());
        assert!(is_aarch64_elf_head(&head));

        head[18..20].copy_from_slice(&62_u16.to_le_bytes());
        assert!(!is_aarch64_elf_head(&head));
        head[18..20].copy_from_slice(&183_u16.to_le_bytes());
        head[5] = 2;
        assert!(!is_aarch64_elf_head(&head));
        assert!(!is_aarch64_elf_head(&head[..10]));
    }

    #[test]
    fn exec_head_budget_reads_one_prefix_per_direct_elf() {
        // Contract runtime.exec.direct-elf-head: classification must reuse
        // the shebang prefix, so N direct execs issue exactly N head reads.
        let mut elf = vec![0_u8; 256];
        elf[..4].copy_from_slice(b"\x7fELF");
        elf[5] = 1;
        elf[18..20].copy_from_slice(&183_u16.to_le_bytes());
        for count in [1, 8, 32] {
            let mut reads = 0;
            for _ in 0..count {
                let (head, direct_aarch64) = inspect_exec_head(|max| {
                    reads += 1;
                    Ok(elf[..max].to_vec())
                })
                .expect("inspect direct ELF head");
                assert_eq!(head, elf);
                assert!(direct_aarch64);
            }
            assert_eq!(reads, count, "direct exec repeated the source head read");
        }
    }

    #[test]
    fn prepared_exec_cache_is_shared_by_in_process_fork() {
        let parent = SyscallDispatcher::new();
        let expected = AddressSpace::from_regions(0x4000, Vec::new()).expect("image");
        let first = parent
            .with_hvpatch_exec_cache(Some("tool".to_owned()), || Ok::<_, ()>(expected.clone()))
            .expect("cache insert");
        let child = parent.fork_clone_in_process(
            crate::thread::ThreadId::synthetic_for_tests(7000),
            crate::thread::ThreadId::synthetic_for_tests(7001),
            7000,
            7001,
        );
        let reused = child
            .with_hvpatch_exec_cache(Some("tool".to_owned()), || -> Result<AddressSpace, ()> {
                panic!("fork child rebuilt a shared prepared exec image")
            })
            .expect("cache hit");

        assert_eq!(first, expected);
        assert_eq!(reused, expected);
    }

    #[cfg(feature = "platform-macos")]
    #[test]
    fn production_hvpatch_exec_builder_emits_only_asid_scoped_leaves() {
        const NON_GLOBAL: u64 = 1 << 11;
        let permissions = carrick_mem::elf::SegmentPerms {
            read: true,
            write: false,
            execute: true,
        };
        let raw = AddressSpace::from_segments(
            0x0040_0000,
            [(
                0x0040_0000,
                permissions,
                0xd503_201f_u32.to_le_bytes().to_vec(),
                0x4000,
            )],
        )
        .expect("synthetic exec image");
        let image = finalize_hvf_exec_base(
            &ExecLoaderCapabilities::capture(&SyscallDispatcher::new()),
            raw,
            false,
            false,
            false,
        )
        .expect("production HVPatch exec builder");
        let tables = image
            .regions()
            .iter()
            .find(|region| region.start == carrick_mem::memory::LINUX_PAGE_TABLES_BASE)
            .expect("exec stage-1 table region");
        for va in [
            0x0040_0000,
            carrick_mem::memory::LINUX_MMAP_BASE,
            carrick_mem::memory::LINUX_SHARED_FILE_BASE,
            carrick_mem::memory::LINUX_STACK_TOP - 0x4000,
            carrick_mem::memory::LINUX_EL1_MAINT_BASE,
            carrick_mem::memory::LINUX_IDENTITY_PAGE_BASE,
            carrick_mem::memory::LINUX_SYSCALL_MAILBOX_BASE,
            carrick_mem::memory::LINUX_ROSETTA_VA_BASE,
        ] {
            let leaf = carrick_mmu_core::aarch64::terminal_descriptor(
                carrick_mmu_core::aarch64::walk_descriptors(
                    tables.bytes(),
                    carrick_mem::memory::LINUX_PAGE_TABLES_BASE,
                    va,
                ),
            );
            assert_ne!(
                leaf & NON_GLOBAL,
                0,
                "production exec leaf at {va:#x} escaped its ASID"
            );
        }
    }
    #[cfg(feature = "platform-macos")]
    #[test]
    fn retained_exec_files_preserve_numeric_preparation_errnos() {
        use std::os::unix::fs::PermissionsExt as _;
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("image");
        std::fs::write(&path, b"not an executable image").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let dispatcher = SyscallDispatcher::new();
        let capability = capture_native_exec_capability(&dispatcher).unwrap();
        // A released origin cannot prove a native child's authority.
        let _origin = dispatcher;
        let load_errno = || {
            let spelling = path.to_str().unwrap();
            let mut payload = vec![0; carrick_core_abi::service::EXEC_PAYLOAD_HEADER_BYTES];
            payload.extend_from_slice(spelling.as_bytes());
            payload.push(0);
            carrick_core_abi::service::encode_exec_payload_header(
                &mut payload,
                carrick_core_abi::service::ExecCall::Execve,
                spelling.len() + 1,
                0,
                0,
            )
            .unwrap();
            let payload = sealed(payload, 0, "/");
            match prepare_native_exec_image(&capability, &payload, no_descriptors) {
                Ok(_) => panic!("invalid image was accepted"),
                Err(errno) => errno.get(),
            }
        };
        assert_eq!(load_errno(), 13, "EACCES before image parsing");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(load_errno(), 8, "ENOEXEC for executable non-ELF");
        std::fs::remove_file(&path).unwrap();
        assert_eq!(load_errno(), 2, "ENOENT after unlink");
    }

    /// Seal a staged payload with a caller's access context, as the ring
    /// owner does from the caller's task row.
    fn sealed(payload: Vec<u8>, fsuid: u32, cwd: &str) -> Vec<u8> {
        sealed_in(payload, fsuid, cwd, None)
    }

    /// Seal a staged payload as the ring owner does, through the production
    /// encoder, from a task row with `fsuid` everywhere, the capabilities
    /// Linux leaves that uid, `cwd` and `root`.
    fn sealed_in(payload: Vec<u8>, fsuid: u32, cwd: &str, root: Option<&str>) -> Vec<u8> {
        seal_task_row(payload, fsuid, cwd, root, None)
    }

    /// Seal as the ring owner does for a root caller with a ring table.
    #[cfg(feature = "platform-macos")]
    fn sealed_with_table(payload: Vec<u8>, cwd: &str, table: Option<[u64; 3]>) -> Vec<u8> {
        seal_task_row(payload, 0, cwd, None, table)
    }

    fn seal_task_row(
        mut payload: Vec<u8>,
        fsuid: u32,
        cwd: &str,
        root: Option<&str>,
        table: Option<[u64; 3]>,
    ) -> Vec<u8> {
        use carrick_personality_linux::identity::{TaskCredentials, TaskGid, TaskUid};
        use carrick_personality_linux::task_fs::{TaskFs, TaskPath};
        let mut credentials = TaskCredentials::ROOT;
        let (uid, gid) = (TaskUid::new(fsuid), TaskGid::new(fsuid));
        (
            credentials.ruid,
            credentials.euid,
            credentials.suid,
            credentials.fsuid,
        ) = (uid, uid, uid, uid);
        (
            credentials.rgid,
            credentials.egid,
            credentials.sgid,
            credentials.fsgid,
        ) = (gid, gid, gid, gid);
        if fsuid != 0 {
            credentials.cap_effective =
                carrick_personality_linux::identity::LinuxCapabilitySet::empty();
            credentials.cap_permitted =
                carrick_personality_linux::identity::LinuxCapabilitySet::empty();
        }
        let fs = TaskFs {
            cwd: TaskPath::new(cwd.as_bytes()).unwrap(),
            root: root.map(|root| TaskPath::new(root.as_bytes()).unwrap()),
        };
        let mut access = Vec::new();
        fs.encode_access(&credentials, 0o022, &mut access).unwrap();
        carrick_core_abi::service::seal_exec_payload_access(&mut payload, &access, table).unwrap();
        payload
    }

    /// A caller whose ring table resolves no descriptor.
    fn no_descriptors(
        _: [u64; 3],
        _: i32,
    ) -> Result<carrick_kernel::dispatch::executable_authority::ExecSource, LinuxErrno> {
        Err(crate::linux_abi::LINUX_ENOSYS)
    }

    fn native_exec_payload(call: carrick_core_abi::service::ExecCall, path: &str) -> Vec<u8> {
        let argv = b"successor\0";
        let mut payload = vec![0; carrick_core_abi::service::EXEC_PAYLOAD_HEADER_BYTES];
        payload.extend_from_slice(path.as_bytes());
        payload.push(0);
        payload.extend_from_slice(&(argv.len() as u32).to_le_bytes());
        payload.extend_from_slice(argv);
        carrick_core_abi::service::encode_exec_payload_header(
            &mut payload,
            call,
            path.len() + 1,
            1,
            0,
        )
        .unwrap();
        payload
    }

    #[test]
    fn native_exec_successor_inherits_realtime_calibration() {
        use std::os::unix::fs::PermissionsExt as _;

        #[cfg(feature = "platform-macos")]
        let elf = synthetic_aarch64_exec();
        #[cfg(any(
            feature = "platform-linux",
            feature = "platform-freebsd",
            feature = "platform-netbsd"
        ))]
        let elf = synthetic_exec(native_guest_elf_machine(), [0; 4]);

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("successor");
        std::fs::write(&path, elf).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();

        // An already running carrier has calibrated its counter before fork.
        let unix_ns = std::time::UNIX_EPOCH.elapsed().unwrap().as_nanos() as u64;
        let base = carrick_mem::vdso::set_realtime_off_ns(
            unix_ns.wrapping_sub(carrick_host::clock::host_clock_uptime_ns()),
        );
        let rootfs =
            carrick_vfs::rootfs::RootFs::from_immutable_host_dir(directory.path()).unwrap();
        let dispatcher = SyscallDispatcher::with_rootfs(rootfs);
        let capability = capture_native_exec_capability(&dispatcher).unwrap();
        let payload = sealed(
            native_exec_payload(carrick_core_abi::service::ExecCall::Execve, "/successor"),
            0,
            "/",
        );
        let addr =
            carrick_mem::vdso::LINUX_VVAR_BASE + carrick_mem::vdso::VVAR_OFF_REALTIME_OFF_NS as u64;
        for delta in [0, 3_600_000_000_000, -3_600_000_000_000] {
            capability.loader.clock.set_realtime_offset_ns(delta);
            let loaded = prepare_native_exec_image(&capability, &payload, no_descriptors).unwrap();
            assert_eq!(
                read_image_u64(&loaded.image, addr),
                carrick_mem::vdso::vvar_realtime_off_ns(base, delta),
                "native exec successor must carry the calibrated realtime word"
            );
        }
    }

    /// #1392: a native child's exec resolves under the cwd and checks
    /// access with the ids its own task row carries in the payload, never
    /// the origin task's live (or captured) cwd and credentials. What the
    /// capability cannot hold (the caller's own `/proc/self` and `/dev/fd`
    /// views, an unsealed payload) stays a counted ENOSYS.
    #[cfg(feature = "platform-macos")]
    #[test]
    fn native_child_exec_resolves_with_the_callers_own_access() {
        use carrick_core_abi::service::ExecCall;
        use std::os::unix::fs::PermissionsExt as _;

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("static-successor");
        std::fs::write(&path, synthetic_aarch64_exec()).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        let absolute = path.to_str().unwrap().to_owned();
        let cwd = directory.path().to_str().unwrap().to_owned();
        let dispatcher = SyscallDispatcher::new();
        let capability = capture_native_exec_capability(&dispatcher).unwrap();
        let enosys = Err(crate::linux_abi::LINUX_ENOSYS);
        let exec = |call, spelling: &str, fsuid, cwd: &str| {
            prepare_native_exec_image(
                &capability,
                &sealed(native_exec_payload(call, spelling), fsuid, cwd),
                no_descriptors,
            )
            .map(|_| ())
        };
        // The origin task moving (red on main: every child exec ENOSYS)
        // changes nothing for a child that carries its own cwd.
        dispatcher.set_cwd("/");
        assert!(exec(ExecCall::Execve, &absolute, 0, "/").is_ok());
        assert!(exec(ExecCall::Execve, "./static-successor", 0, &cwd).is_ok());
        assert!(exec(ExecCall::Execve, "static-successor", 0, &cwd).is_ok());
        assert_eq!(
            exec(ExecCall::Execve, "./static-successor", 0, "/"),
            Err(crate::linux_abi::LINUX_ENOENT),
            "the base is the caller's cwd, not the image's directory"
        );
        // The caller's own ids decide access: 0700 root-owned is EACCES to
        // uid 1000 (the temp file's real owner maps to root in the VFS).
        assert_eq!(
            exec(ExecCall::Execve, &absolute, 1000, "/"),
            Err(crate::linux_abi::LINUX_EACCES)
        );
        // /proc/self and /dev/fd name the caller, not the boot task.
        assert_eq!(exec(ExecCall::Execve, "/proc/self/exe", 0, "/"), enosys);
        assert_eq!(exec(ExecCall::Execve, "self/exe", 0, "/proc"), enosys);
        assert_eq!(exec(ExecCall::Execve, "/dev/fd/3", 0, "/"), enosys);
        // An AT_EMPTY_PATH or dirfd exec needs the caller's descriptor table.
        assert_eq!(
            exec(
                ExecCall::Execveat {
                    dirfd: 3,
                    flags: carrick_abi::LINUX_AT_EMPTY_PATH as u32
                },
                "",
                0,
                "/"
            ),
            enosys
        );
        // A relative execveat resolves from a descriptor the capability
        // does not hold: unrouted, never EBADF (review #1409, 3).
        assert_eq!(
            exec(
                ExecCall::Execveat { dirfd: 3, flags: 0 },
                "static-successor",
                0,
                &cwd
            ),
            enosys
        );
        // A chrooted caller's exec is unrouted until it resolves under its
        // root; a root of `/` is the global root (review #1409, 2).
        let chrooted = |root| {
            prepare_native_exec_image(
                &capability,
                &sealed_in(
                    native_exec_payload(ExecCall::Execve, &absolute),
                    0,
                    "/",
                    Some(root),
                ),
                no_descriptors,
            )
            .map(|_| ())
        };
        assert_eq!(chrooted("/jail"), enosys);
        assert!(chrooted("/").is_ok());
        // A no-follow execveat is never served as a following lookup.
        assert_eq!(
            exec(
                ExecCall::Execveat {
                    dirfd: -100,
                    flags: carrick_abi::LINUX_AT_SYMLINK_NOFOLLOW as u32
                },
                &absolute,
                0,
                "/"
            ),
            enosys
        );
        // A payload its ring owner never sealed carries no authority at all.
        assert_eq!(
            prepare_native_exec_image(
                &capability,
                &native_exec_payload(ExecCall::Execve, &absolute),
                no_descriptors,
            )
            .map(|_| ()),
            enosys
        );
        drop(dispatcher);
    }

    /// `fexecve` from a native fork child (#1530): `execveat(fd, "",
    /// AT_EMPTY_PATH)` names the caller's own descriptor. The ring seals its
    /// descriptor table into the request; the service takes the object
    /// behind `fd` in that table and executes it. Linux runs the open file,
    /// never its name: replacing the path after the open must not change
    /// what runs. Red on the path-recovery version: it re-resolved the
    /// recorded path and loaded the replacement (ENOEXEC here).
    #[cfg(feature = "platform-macos")]
    #[test]
    fn native_child_fexecve_executes_the_open_file_not_its_path() {
        use carrick_core_abi::service::ExecCall;
        use carrick_kernel::dispatch::executable_authority::ExecSource;
        use std::os::unix::fs::PermissionsExt as _;

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("static-successor");
        std::fs::write(&path, synthetic_aarch64_exec()).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        let absolute = path.to_str().unwrap().to_owned();
        let dispatcher = SyscallDispatcher::new();
        let capability = capture_native_exec_capability(&dispatcher).unwrap();
        let fexecve = ExecCall::Execveat {
            dirfd: 3,
            flags: carrick_abi::LINUX_AT_EMPTY_PATH as u32,
        };
        let table = [7, 8, 9];
        let payload = |table| sealed_with_table(native_exec_payload(fexecve, ""), "/tmp", table);
        // The caller opened the image; then another task replaced the file at
        // that path with a non-image.
        let opened =
            ExecSource::host(std::fs::File::open(&path).unwrap(), absolute.clone()).unwrap();
        let replacement = directory.path().join("replacement");
        std::fs::write(&replacement, b"not an executable image").unwrap();
        std::fs::set_permissions(&replacement, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::rename(&replacement, &path).unwrap();

        let asked = std::cell::Cell::new(None);
        let served = prepare_native_exec_image(&capability, &payload(Some(table)), |t, fd| {
            asked.set(Some((t, fd)));
            Ok(opened.clone())
        })
        .map(|loaded| loaded.source.resolved_path().to_owned());
        assert_eq!(
            served,
            Ok(absolute.clone()),
            "fexecve runs the opened image, never the replacement at its path"
        );
        assert_eq!(
            asked.get(),
            Some((table, 3)),
            "selected in the caller's own table"
        );
        for spelling in ["/proc/self/fd/3", "/dev/fd/3"] {
            let served = prepare_native_exec_image(
                &capability,
                &sealed_with_table(
                    native_exec_payload(ExecCall::Execve, spelling),
                    "/tmp",
                    Some(table),
                ),
                |selected, fd| {
                    assert_eq!((selected, fd), (table, 3));
                    Ok(opened.clone())
                },
            )
            .map(|loaded| loaded.source.resolved_path().to_owned());
            assert_eq!(served, Ok(absolute.clone()), "opened object for {spelling}");
        }
        // A closed descriptor is EBADF, as Linux reports it.
        assert_eq!(
            prepare_native_exec_image(&capability, &payload(Some(table)), |_, _| {
                Err(crate::linux_abi::LINUX_EBADF)
            })
            .map(|_| ()),
            Err(crate::linux_abi::LINUX_EBADF)
        );
        // Without a sealed table the descriptor is unrouted, never guessed.
        assert_eq!(
            prepare_native_exec_image(&capability, &payload(None), |_, _| {
                panic!("no table: nothing to select")
            })
            .map(|_| ()),
            Err(crate::linux_abi::LINUX_ENOSYS)
        );
        // An fexecve'd script is unrouted: its interpreter would reopen it by
        // name.
        let script = directory.path().join("script");
        std::fs::write(&script, b"#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let script_source = ExecSource::host(
            std::fs::File::open(&script).unwrap(),
            script.to_str().unwrap().to_owned(),
        )
        .unwrap();
        assert_eq!(
            prepare_native_exec_image(&capability, &payload(Some(table)), |_, _| {
                Ok(script_source.clone())
            })
            .map(|_| ()),
            Err(crate::linux_abi::LINUX_ENOSYS)
        );
        drop(dispatcher);
    }

    #[cfg(feature = "platform-macos")]
    #[test]
    fn retained_exec_capability_prepares_a_static_binary_successor() {
        use std::os::unix::fs::PermissionsExt as _;

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("static-successor");
        std::fs::write(&path, synthetic_aarch64_exec()).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        let dispatcher = SyscallDispatcher::new();
        let capability = capture_native_exec_capability(&dispatcher).unwrap();
        // A released origin cannot prove a native child's authority.
        let _origin = dispatcher;

        let spelling = path.to_str().unwrap();
        let argv = b"static-successor\0";
        let env = b"WITNESS=exec\0";
        let mut payload = vec![0; carrick_core_abi::service::EXEC_PAYLOAD_HEADER_BYTES];
        payload.extend_from_slice(spelling.as_bytes());
        payload.push(0);
        // Each argv/envp string is a u32 length prefix plus its NUL-terminated bytes.
        for string in [argv.as_slice(), env.as_slice()] {
            payload.extend_from_slice(&(string.len() as u32).to_le_bytes());
            payload.extend_from_slice(string);
        }
        carrick_core_abi::service::encode_exec_payload_header(
            &mut payload,
            carrick_core_abi::service::ExecCall::Execve,
            spelling.len() + 1,
            1,
            1,
        )
        .unwrap();

        let payload = sealed(payload, 0, "/");
        let loaded = prepare_native_exec_image(&capability, &payload, no_descriptors).unwrap();
        assert_eq!(loaded.image.entry(), 0x400000);
        assert_eq!(
            loaded.image.read_bytes(0x400000, 4).unwrap(),
            0xd503_201f_u32.to_le_bytes()
        );
        let stack = loaded.image.initial_stack_pointer().unwrap();
        assert_eq!(read_image_u64(&loaded.image, stack), 1);
        let argv0 = read_image_u64(&loaded.image, stack + 8);
        assert_eq!(
            read_image_c_string(&loaded.image, argv0),
            b"static-successor"
        );
    }

    /// A minimal ET_DYN AArch64 image, as the dynamic loader is.
    #[cfg(feature = "platform-macos")]
    fn synthetic_aarch64_interpreter() -> Vec<u8> {
        let mut elf = synthetic_aarch64_exec();
        const ET_DYN: u16 = 3;
        elf[16..18].copy_from_slice(&ET_DYN.to_le_bytes());
        elf[24..32].copy_from_slice(&0x1000_u64.to_le_bytes());
        let ph = 64;
        elf[ph + 16..ph + 24].copy_from_slice(&0x1000_u64.to_le_bytes());
        elf[ph + 24..ph + 32].copy_from_slice(&0x1000_u64.to_le_bytes());
        elf
    }

    /// A minimal ET_EXEC AArch64 image whose PT_INTERP names `interpreter`.
    #[cfg(feature = "platform-macos")]
    fn synthetic_dynamic_aarch64_exec(interpreter: &str) -> Vec<u8> {
        const PT_INTERP: u32 = 3;
        let mut elf = synthetic_aarch64_exec();
        // Two program headers: PT_LOAD (already at 64) and PT_INTERP at 120.
        elf[56..58].copy_from_slice(&2_u16.to_le_bytes());
        let interp_offset = 0x200_u64;
        let mut name = interpreter.as_bytes().to_vec();
        name.push(0);
        elf[interp_offset as usize..interp_offset as usize + name.len()].copy_from_slice(&name);
        let ph = 64 + 56;
        elf[ph..ph + 4].copy_from_slice(&PT_INTERP.to_le_bytes());
        elf[ph + 4..ph + 8].copy_from_slice(&4_u32.to_le_bytes());
        elf[ph + 8..ph + 16].copy_from_slice(&interp_offset.to_le_bytes());
        elf[ph + 16..ph + 24].copy_from_slice(&(0x400000 + interp_offset).to_le_bytes());
        elf[ph + 24..ph + 32].copy_from_slice(&(0x400000 + interp_offset).to_le_bytes());
        elf[ph + 32..ph + 40].copy_from_slice(&(name.len() as u64).to_le_bytes());
        elf[ph + 40..ph + 48].copy_from_slice(&(name.len() as u64).to_le_bytes());
        elf[ph + 48..ph + 56].copy_from_slice(&1_u64.to_le_bytes());
        elf
    }

    /// #937: a native fork child's exec of a dynamically linked binary in a
    /// usrmerge rootfs (`/lib -> usr/lib`) must resolve its PT_INTERP through
    /// the layered rootfs, exactly as the host-owned exec does.
    #[cfg(feature = "platform-macos")]
    #[test]
    /// Loader control only; the local custody checks are not live MM observations.
    fn native_child_exec_prepares_a_dynamic_binary_through_a_usrmerge_rootfs() {
        use std::os::unix::fs::PermissionsExt as _;

        let lower = tempfile::tempdir().unwrap();
        let root = lower.path();
        std::fs::create_dir_all(root.join("usr/lib")).unwrap();
        std::fs::create_dir_all(root.join("usr/bin")).unwrap();
        std::os::unix::fs::symlink("usr/lib", root.join("lib")).unwrap();
        std::os::unix::fs::symlink("usr/bin", root.join("bin")).unwrap();
        let interpreter = root.join("usr/lib/ld-linux-aarch64.so.1");
        std::fs::write(&interpreter, synthetic_aarch64_interpreter()).unwrap();
        std::fs::set_permissions(&interpreter, std::fs::Permissions::from_mode(0o755)).unwrap();
        let binary = root.join("usr/bin/true");
        std::fs::write(
            &binary,
            synthetic_dynamic_aarch64_exec("/lib/ld-linux-aarch64.so.1"),
        )
        .unwrap();
        std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink("usr/bin/true", root.join("launch")).unwrap();
        let rootfs = carrick_vfs::rootfs::RootFs::from_immutable_host_dir(root).unwrap();
        let dispatcher = SyscallDispatcher::with_rootfs(rootfs);

        // The host-owned exec resolves the interpreter (control).
        let context = dispatcher.capture_one_task_context().unwrap();
        let files = dispatcher.capture_exec_files(&context).unwrap();
        let loader = ExecLoaderCapabilities::capture(&dispatcher);
        drop(context);
        for spelling in ["/usr/bin/true", "/bin/true", "usr/bin/true", "/launch"] {
            load_execve_image(&loader, &files, spelling, vec![], vec![], false)
                .unwrap_or_else(|errno| panic!("host-owned exec of {spelling}: errno {errno:?}"));
        }

        let capability = capture_native_exec_capability(&dispatcher).unwrap();
        for spelling in ["/usr/bin/true", "/bin/true", "usr/bin/true", "/launch"] {
            let payload = sealed(
                native_exec_payload(carrick_core_abi::service::ExecCall::Execve, spelling),
                0,
                "/",
            );
            let loaded = prepare_native_exec_image(&capability, &payload, no_descriptors)
                .unwrap_or_else(|errno| panic!("native exec of {spelling}: errno {errno:?}"));
            assert_ne!(loaded.image.entry(), 0x400000, "entered the interpreter");
            let mut custody = carrick_hal::fork_stock::ForkHostBackingCustody::default();
            custody.bind_executable(dispatcher.retain_native_executable(loaded.source));
            assert_eq!(
                custody.executable().unwrap().display_path(),
                "/usr/bin/true"
            );
            let failed = sealed(
                native_exec_payload(carrick_core_abi::service::ExecCall::Execve, "/missing"),
                0,
                "/",
            );
            assert!(
                matches!(prepare_native_exec_image(&capability, &failed, no_descriptors), Err(errno) if errno.get() == 2)
            );
            assert_eq!(
                custody.executable().unwrap().display_path(),
                "/usr/bin/true"
            );
        }
        drop(dispatcher);
    }

    #[test]
    fn native_exec_capability_outlives_context_without_host_task_lookup() {
        let dispatcher = SyscallDispatcher::new();
        let context = dispatcher.capture_one_task_context().unwrap();
        let id = carrick_kernel::dispatch::exec_files::native_exec_capability(&context);
        let capability = capture_native_exec_capability(&dispatcher).unwrap();
        drop(context);

        assert_eq!(capability.id, id);
        assert!(matches!(
            capability.files.caller(),
            carrick_kernel::dispatch::exec_files::ExecCaller::Host { .. }
        ));
    }

    #[test]
    fn native_exec_capability_is_the_exact_extra_mount_owner() {
        let dispatcher = SyscallDispatcher::new();
        let container = dispatcher.container().id();
        let mut retirement = dispatcher.prepare_mount_retirement();
        let capability = capture_native_exec_capability(&dispatcher).unwrap();
        drop(dispatcher);

        assert_eq!(
            retirement.prepare(),
            Err(
                carrick_kernel::dispatch::fs::state::MountRetirementError::LiveOwners {
                    container,
                    owners: 2,
                    census: carrick_kernel::dispatch::fs::state::MountOwnerCensus {
                        exec_capabilities: 1,
                        retirements: 1,
                        ..Default::default()
                    },
                },
            )
        );
        drop(capability);
        retirement.prepare().unwrap();
    }

    /// #1093 S3: a native fork child's exec prepares the build's own guest
    /// machine through the production entry point (EM_X86_64 on an x86_64
    /// host, which runs x86 guests natively with no Rosetta redirect), and
    /// the other ISA's image is a machine mismatch.
    #[cfg(feature = "platform-linux")]
    #[test]
    fn native_child_exec_prepares_the_native_guest_machine_through_the_production_entry() {
        use carrick_core_abi::service::ExecCall;

        let (native, foreign) = if cfg!(target_arch = "x86_64") {
            (EM_X86_64, EM_AARCH64)
        } else {
            (EM_AARCH64, EM_X86_64)
        };
        // A container rootfs: the retained filesystem is the only authority
        // that can resolve the image (no host-file fallback on this lane).
        let mut layer = tar::Builder::new(Vec::new());
        for (name, machine) in [("native-successor", native), ("foreign-successor", foreign)] {
            let image = synthetic_exec(machine, [0x90, 0x90, 0x90, 0xc3]);
            let mut header = tar::Header::new_gnu();
            header.set_size(image.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            layer
                .append_data(&mut header, format!("bin/{name}"), image.as_slice())
                .unwrap();
        }
        let rootfs =
            carrick_vfs::rootfs::RootFs::from_layers([carrick_vfs::rootfs::LayerSource::Tar(
                layer.into_inner().unwrap(),
            )])
            .unwrap();
        let native_path = "/bin/native-successor".to_owned();
        let foreign_path = "/bin/foreign-successor".to_owned();
        let dispatcher = SyscallDispatcher::with_rootfs(rootfs);
        let capability = capture_native_exec_capability(&dispatcher).unwrap();
        let prepare = |path: &str| {
            prepare_native_exec_image(
                &capability,
                &sealed(native_exec_payload(ExecCall::Execve, path), 0, "/"),
                no_descriptors,
            )
        };

        let loaded = prepare(&native_path).expect("the native machine's successor prepares");
        assert_eq!(loaded.image.entry(), 0x400000);
        assert!(loaded.binfmt_argv.is_none(), "no Rosetta redirect");
        // The image carries the ring's argv and exec path on its initial
        // stack, exactly as the AArch64 path stages them.
        let sp = loaded.image.initial_stack_pointer().expect("initial stack");
        assert_eq!(read_image_u64(&loaded.image, sp), 1, "argc");
        let argv0 = read_image_u64(&loaded.image, sp + 8);
        assert_eq!(read_image_c_string(&loaded.image, argv0), b"successor");
        assert_eq!(execfn(&loaded.image), native_path.as_bytes());
        assert!(
            loaded
                .image
                .file_mappings()
                .iter()
                .any(|mapping| mapping.start == 0x400000 && mapping.path == native_path),
            "the main image is named by its resolved path"
        );

        // The other ISA's ELF is not this build's machine.
        match prepare(&foreign_path) {
            Ok(_) => panic!("a foreign-machine ELF prepared"),
            Err(errno) => assert_eq!(errno, crate::linux_abi::LINUX_ENOEXEC),
        }
    }

    /// A static ET_EXEC x86-64 ELF whose one R+X PT_LOAD maps its own
    /// program headers, as the x86 CPL0 build requires, entering at 0x401000.
    #[cfg(all(feature = "platform-linux", target_arch = "x86_64"))]
    pub(crate) fn static_x86_successor() -> Vec<u8> {
        let mut elf = synthetic_exec(EM_X86_64, [0x0f, 0x05, 0x0f, 0x0b]);
        let ph = 64;
        elf[24..32].copy_from_slice(&0x401000_u64.to_le_bytes());
        elf[ph + 8..ph + 16].copy_from_slice(&0_u64.to_le_bytes());
        elf[ph + 32..ph + 40].copy_from_slice(&0x1004_u64.to_le_bytes());
        elf[ph + 40..ph + 48].copy_from_slice(&0x2000_u64.to_le_bytes());
        elf
    }

    /// An exec payload naming `path` with `argv`, sealed with root access.
    #[cfg(all(feature = "platform-linux", target_arch = "x86_64"))]
    fn x86_exec_payload(
        call: carrick_core_abi::service::ExecCall,
        path: &str,
        argv: &[&[u8]],
        table: Option<[u64; 3]>,
    ) -> Vec<u8> {
        seal_task_row(
            unsealed_x86_exec_payload(call, path, argv),
            0,
            "/",
            None,
            table,
        )
    }

    /// A request as the ring stages it, before any caller access is sealed:
    /// how the initial host root's request crosses (#2142).
    #[cfg(all(feature = "platform-linux", target_arch = "x86_64"))]
    fn unsealed_x86_exec_payload(
        call: carrick_core_abi::service::ExecCall,
        path: &str,
        argv: &[&[u8]],
    ) -> Vec<u8> {
        let mut payload = vec![0; carrick_core_abi::service::EXEC_PAYLOAD_HEADER_BYTES];
        payload.extend_from_slice(path.as_bytes());
        payload.push(0);
        for arg in argv {
            payload.extend_from_slice(&(arg.len() as u32 + 1).to_le_bytes());
            payload.extend_from_slice(arg);
            payload.push(0);
        }
        carrick_core_abi::service::encode_exec_payload_header(
            &mut payload,
            call,
            path.len() + 1,
            argv.len(),
            0,
        )
        .unwrap();
        payload
    }

    /// #2142: the x86 run root's exec request crosses unsealed and resolves
    /// under the root's own capability; a descendant's must carry its sealed
    /// access, and a sealed request is no root's. The root's load carries
    /// the identity its successor reports, as the caller named it.
    #[cfg(all(feature = "platform-linux", target_arch = "x86_64"))]
    #[test]
    fn x86_root_exec_resolves_under_the_root_capability_only_when_unsealed() {
        use carrick_core_abi::service::{ExecCall, ServiceOrigin};

        let mut layer = tar::Builder::new(Vec::new());
        let successor = static_x86_successor();
        let mut header = tar::Header::new_gnu();
        header.set_size(successor.len() as u64);
        header.set_mode(0o755);
        header.set_cksum();
        layer
            .append_data(&mut header, "bin/successor", successor.as_slice())
            .unwrap();
        let rootfs =
            carrick_vfs::rootfs::RootFs::from_layers([carrick_vfs::rootfs::LayerSource::Tar(
                layer.into_inner().unwrap(),
            )])
            .unwrap();
        let dispatcher = std::sync::Mutex::new(SyscallDispatcher::with_rootfs(rootfs));
        let unsealed = unsealed_x86_exec_payload(ExecCall::Execve, "/bin/successor", &[b"run"]);
        let sealed = x86_exec_payload(ExecCall::Execve, "/bin/successor", &[b"run"], None);
        let errno = |result: Result<_, LinuxErrno>| result.map(|_| ()).unwrap_err().get();

        let loaded = load_native_x86_exec(&dispatcher, ServiceOrigin::Initial, &unsealed)
            .expect("the root's unsealed request loads");
        assert_eq!(loaded.image.entry().entry.raw(), 0x401000);
        let identity = loaded
            .root
            .expect("the root's load carries its Kernel half")
            .downcast::<RingRootExecLoad>()
            .expect("the runtime's root load")
            .identity;
        assert_eq!(
            (
                identity.path.as_str(),
                identity.argv.as_slice(),
                identity.command_line.as_str()
            ),
            ("/bin/successor", ["run".to_owned()].as_slice(), "run")
        );
        assert!(
            identity.binfmt_argv.is_none(),
            "x86 takes no Rosetta redirect"
        );

        assert_eq!(
            errno(load_native_x86_exec(
                &dispatcher,
                ServiceOrigin::Descendant,
                &unsealed
            )),
            38,
            "a descendant's request without its sealed access is unrouted"
        );
        assert_eq!(
            errno(load_native_x86_exec(
                &dispatcher,
                ServiceOrigin::Initial,
                &sealed
            )),
            38,
            "a sealed request is no root's"
        );
        let loaded = load_native_x86_exec(&dispatcher, ServiceOrigin::Descendant, &sealed)
            .expect("a descendant's sealed request loads");
        assert!(
            loaded.root.is_none(),
            "only the root's load has a Kernel half"
        );
        let missing = unsealed_x86_exec_payload(ExecCall::Execve, "/bin/missing", &[b"missing"]);
        assert_eq!(
            errno(load_native_x86_exec(
                &dispatcher,
                ServiceOrigin::Initial,
                &missing
            )),
            2
        );
    }

    /// #1093 S4c slice c: a native child's exec on the x86 CPL0 carrier
    /// loads through the shared request parse and resolver, by path, by
    /// `#!` script and by descriptor (`fexecve`), as the image the CPL0
    /// build maps; and refuses with execve(2)'s errnos before any carrier
    /// resource is reserved: ENOENT (2), ENOEXEC (8) for a non-ELF or
    /// another machine's ELF, and E2BIG (7) when a `#!` interpreter's
    /// strings push the arguments past Linux's charge.
    #[cfg(all(feature = "platform-linux", target_arch = "x86_64"))]
    #[test]
    fn native_child_x86_exec_loads_its_successor_through_the_shared_loader() {
        use carrick_core_abi::service::ExecCall;
        use carrick_kernel::dispatch::executable_authority::ExecSource;

        let mut layer = tar::Builder::new(Vec::new());
        let entries: [(&str, Vec<u8>); 5] = [
            ("bin/successor", static_x86_successor()),
            ("bin/script", b"#!/bin/successor -x\n".to_vec()),
            ("bin/text", b"not an executable image".to_vec()),
            ("bin/textscript", b"#!/bin/text\n".to_vec()),
            (
                "bin/arm",
                synthetic_exec(EM_AARCH64, [0x1f, 0x20, 0x03, 0xd5]),
            ),
        ];
        for (name, bytes) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_size(bytes.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            layer
                .append_data(&mut header, name, bytes.as_slice())
                .unwrap();
        }
        let rootfs =
            carrick_vfs::rootfs::RootFs::from_layers([carrick_vfs::rootfs::LayerSource::Tar(
                layer.into_inner().unwrap(),
            )])
            .unwrap();
        let dispatcher = SyscallDispatcher::with_rootfs(rootfs);
        let capability = capture_native_exec_capability(&dispatcher).unwrap();
        let load = |path: &str, argv: &[&[u8]]| {
            prepare_native_x86_exec_image(
                &capability,
                NativeExecAuthority::Sealed,
                &x86_exec_payload(ExecCall::Execve, path, argv, None),
                no_descriptors,
            )
            .map(|loaded| loaded.image)
        };

        let image = load("/bin/successor", &[b"successor"]).expect("a static successor loads");
        assert_eq!(image.entry().entry.raw(), 0x401000);
        assert_eq!(image.argv(), [b"successor".to_vec()]);
        assert!(image.demand().tables > 0 && image.demand().data > 0);

        let script = load("/bin/script", &[b"script", b"arg"]).expect("a script loads");
        assert_eq!(
            script.argv(),
            [
                b"/bin/successor".to_vec(),
                b"-x".to_vec(),
                b"/bin/script".to_vec(),
                b"arg".to_vec(),
            ],
            "Linux's #! argv"
        );

        let errno = |result: Result<_, LinuxErrno>| result.map(|_| ()).unwrap_err().get();
        assert_eq!(errno(load("/bin/missing", &[b"missing"])), 2);
        assert_eq!(errno(load("/bin/text", &[b"text"])), 8);
        assert_eq!(errno(load("/bin/arm", &[b"arm"])), 8);
        // Under ARG_MAX as staged; the interpreter's strings push it over.
        let filler = vec![b'f'; 128 * 1024 - 1];
        let mut argv: Vec<&[u8]> = vec![b"script"];
        argv.extend(std::iter::repeat_n(filler.as_slice(), 15));
        // Staged: 17 entries' pointer slots plus both terminators, "script",
        // fifteen fillers, then the tail, four bytes under ARG_MAX.
        let near = 2 * 1024 * 1024 - 4 - 19 * 8 - 7 - 15 * 128 * 1024;
        let tail = vec![b't'; near - 1];
        argv.push(&tail);
        assert_eq!(errno(load("/bin/script", &argv)), 7);
        // The same expansion through an interpreter that is no ELF at all:
        // Linux counts the strings before it looks at the image, so E2BIG,
        // never the image's ENOEXEC.
        assert_eq!(errno(load("/bin/textscript", &[b"textscript"])), 8);
        assert_eq!(errno(load("/bin/textscript", &argv)), 7);

        // fexecve runs the descriptor's own object, here a host file.
        let directory = tempfile::tempdir().unwrap();
        let opened = directory.path().join("opened");
        carrick_test_support::executable::write_executable(&opened, static_x86_successor());
        let source = ExecSource::host(
            std::fs::File::open(&opened).unwrap(),
            opened.to_str().unwrap().to_owned(),
        )
        .unwrap();
        let fexecve = ExecCall::Execveat {
            dirfd: 3,
            flags: carrick_abi::LINUX_AT_EMPTY_PATH as u32,
        };
        let table = [7, 8, 9];
        let asked = std::cell::Cell::new(None);
        let by_descriptor = prepare_native_x86_exec_image(
            &capability,
            NativeExecAuthority::Sealed,
            &x86_exec_payload(fexecve, "", &[b"opened"], Some(table)),
            |t, fd| {
                asked.set(Some((t, fd)));
                Ok(source.clone())
            },
        )
        .expect("fexecve loads the open file")
        .image;
        assert_eq!(asked.get(), Some((table, 3)));
        assert_eq!(by_descriptor.entry().entry.raw(), 0x401000);

        std::fs::remove_file(&opened).unwrap();
        let resolve = |selected, fd| {
            assert_eq!(selected, table);
            match fd {
                3 => Ok(source.clone()),
                9 => Err(carrick_abi::LINUX_EBADF),
                _ => panic!("unexpected descriptor {fd}"),
            }
        };
        for spelling in ["/proc/self/fd/3", "/dev/fd/3"] {
            let image = prepare_native_x86_exec_image(
                &capability,
                NativeExecAuthority::Sealed,
                &x86_exec_payload(ExecCall::Execve, spelling, &[b"opened"], Some(table)),
                resolve,
            )
            .expect("execve of an fd path loads the open file")
            .image;
            assert_eq!(image.entry().entry.raw(), 0x401000);
        }
        for (spelling, errno) in [
            ("/proc/self/fd/9", carrick_abi::LINUX_ENOENT),
            ("/proc/self/fd/3/", carrick_abi::LINUX_ENOTDIR),
            ("/proc/self/fd/03", carrick_abi::LINUX_ENOENT),
            ("/proc/self/exe", carrick_abi::LINUX_ENOSYS),
        ] {
            let result = prepare_native_x86_exec_image(
                &capability,
                NativeExecAuthority::Sealed,
                &x86_exec_payload(ExecCall::Execve, spelling, &[b"opened"], Some(table)),
                resolve,
            );
            assert_eq!(result.map(|_| ()), Err(errno), "{spelling}");
        }
    }

    // The name predates `prepare_native_guest_exec`, which now also serves
    // the run root; the receipt gate tracks the test by this name.
    #[test]
    fn prepare_native_child_exec_loads_target_guest_arch_and_refuses_unauthenticated() {
        use carrick_core_abi::service::{
            ExecCall, ExecCapabilityId, ExecPayloadDescriptor, ServiceBirth, ServiceIdentity,
            ServiceOperation, ServiceOrigin, ServiceRequest,
        };
        use carrick_core_abi::{EntryThreadGeneration, SnapshotGeneration};
        use carrick_el1_abi::{El1MmHandle, ReservationMm};
        use carrick_guest_arch::{GuestLen, GuestVa, NativeOrdinal};
        use carrick_sched_core::RecordRef;
        use carrick_sched_core::process::{TaskId, TaskKey, TaskSerial};
        use std::num::{NonZeroI32, NonZeroU64};
        use std::os::unix::fs::PermissionsExt as _;

        const EM_X86_64_LOCAL: u16 = 62;
        let root_dir = tempfile::tempdir().unwrap();
        let bin_dir = root_dir.path().join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        let arm_bin = bin_dir.join("arm-helper");
        std::fs::write(
            &arm_bin,
            synthetic_exec(EM_AARCH64, 0xd503_201f_u32.to_le_bytes()),
        )
        .unwrap();
        std::fs::set_permissions(&arm_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let x86_bin = bin_dir.join("x86-helper");
        std::fs::write(&x86_bin, synthetic_exec(EM_X86_64_LOCAL, [0x90; 4])).unwrap();
        std::fs::set_permissions(&x86_bin, std::fs::Permissions::from_mode(0o755)).unwrap();

        let rootfs = carrick_vfs::rootfs::RootFs::from_immutable_host_dir(root_dir.path()).unwrap();
        let dispatcher = SyscallDispatcher::with_rootfs(rootfs);

        struct ExecTestRegion(carrick_test_support::ZeroedBox<carrick_test_support::TestEl1Region>);
        impl ExecTestRegion {
            fn reservations(&self) -> &carrick_el1::memory::reservations::SharedReservations {
                // SAFETY: aligned allocation retains the full ABI region.
                unsafe {
                    &*self
                        .0
                        .as_ptr()
                        .add(carrick_el1_abi::EL1_RESERVATIONS_OFFSET as usize)
                        .cast()
                }
            }
            fn zone(&self) -> &carrick_el1_abi::ZoneTables {
                // SAFETY: aligned allocation retains the full ABI region.
                unsafe {
                    &*self
                        .0
                        .as_ptr()
                        .add(carrick_el1_abi::EL1_ZONE_OFFSET as usize)
                        .cast()
                }
            }
        }
        struct ExecTestView(Arc<ExecTestRegion>, [(ReservationMm, usize); 3]);
        impl carrick_kernel::dispatch::mem::el1_reservations::PreparedHostReservations for ExecTestView {
            fn lock(
                &self,
                mm: ReservationMm,
                wait: &dyn carrick_el1::memory::reservations::RootWait,
            ) -> Result<carrick_el1::memory::reservations::Reservations<'_>, carrick_el1_abi::Refusal>
            {
                let index = self
                    .1
                    .iter()
                    .find_map(|&(id, idx)| (id == mm).then_some(idx))
                    .ok_or(carrick_el1_abi::Refusal::Stale)?;
                fn deliver(
                    zone: &carrick_el1_abi::ZoneTables,
                    _: carrick_sched_core::Waker,
                    effects: carrick_sched_core::object_wait::OwnedObjectWakeEffects<
                        '_,
                        carrick_el1_abi::Aarch64ParkedContext,
                    >,
                ) {
                    carrick_kernel::el1_zone::complete_host_object_wake(zone, effects);
                }
                let venue = carrick_el1::memory::reservations::RootReleaseVenue::new(
                    self.0.reservations(),
                    carrick_sched_core::spaces::notification::SpaceReleaseVenue {
                        zone: self.0.zone(),
                        waker: carrick_sched_core::Waker::Host,
                        deliver:
                            carrick_sched_core::spaces::notification::SpaceWakeDelivery::Function(
                                deliver,
                            ),
                    },
                )?;
                venue.lock(index, mm, wait)
            }
        }
        struct ExecTestProvider(Arc<ExecTestRegion>, [(ReservationMm, usize); 3]);
        impl carrick_kernel::dispatch::mem::el1_reservations::HostReservationProvider for ExecTestProvider {
            fn private_file_venue(&self) -> carrick_guest_mem::PrivateFileVenue {
                carrick_guest_mem::PrivateFileVenue::OwnerGrant
            }
            fn prepare(
                &self,
            ) -> Result<
                Box<dyn carrick_kernel::dispatch::mem::el1_reservations::PreparedHostReservations>,
                carrick_el1_abi::Refusal,
            > {
                Ok(Box::new(ExecTestView(Arc::clone(&self.0), self.1)))
            }
        }

        // SAFETY: `TestEl1Region` is valid zero-initialized ABI storage.
        let region = Arc::new(ExecTestRegion(unsafe {
            carrick_test_support::ZeroedBox::new_zeroed()
        }));
        let successor_arm = ReservationMm::new(7).unwrap();
        let successor_x86 = ReservationMm::new(8).unwrap();
        let successor_root = ReservationMm::new(9).unwrap();
        let mem_layout = carrick_kernel::memory::MemoryLayout::hvf_default();
        let res_layout = carrick_core_abi::Layout {
            heap: carrick_el1_abi::ReservationRange::new(
                mem_layout.heap_base,
                mem_layout.heap_base + mem_layout.heap_size,
            )
            .unwrap(),
            arena: carrick_el1_abi::ReservationRange::new(
                mem_layout.mmap_base,
                mem_layout.mmap_base + mem_layout.mmap_size,
            )
            .unwrap(),
            policy: carrick_core_abi::ReservationPolicyPayload::new([
                mem_layout.heap_base,
                u64::MAX,
                u64::MAX,
                0,
                0,
            ]),
        };
        let arm_idx = region
            .zone()
            .spaces
            .publish_closed(successor_arm.raw(), 0x30000, 0x30000)
            .unwrap()
            .index();
        region
            .reservations()
            .publish(arm_idx, successor_arm, res_layout)
            .unwrap();
        let x86_idx = region
            .zone()
            .spaces
            .publish_closed(successor_x86.raw(), 0x40000, 0x40000)
            .unwrap()
            .index();
        region
            .reservations()
            .publish(x86_idx, successor_x86, res_layout)
            .unwrap();
        let root_idx = region
            .zone()
            .spaces
            .publish_closed(successor_root.raw(), 0x50000, 0x50000)
            .unwrap()
            .index();
        region
            .reservations()
            .publish(root_idx, successor_root, res_layout)
            .unwrap();
        dispatcher
            .install_reservation_provider(Arc::new(ExecTestProvider(
                Arc::clone(&region),
                [
                    (successor_arm, arm_idx),
                    (successor_x86, x86_idx),
                    (successor_root, root_idx),
                ],
            )))
            .unwrap();

        let cap = capture_native_exec_capability(&dispatcher).unwrap();
        let successor = successor_arm;
        // SAFETY: synthetic unit-test handle; never dereferenced against a live zone.
        let child_mm = unsafe {
            El1MmHandle::from_admitted_owner(
                NonZeroU64::new(1).unwrap(),
                ReservationMm::new(5).unwrap(),
                NonZeroU64::new(1).unwrap(),
            )
        };
        let make_request = |origin: ServiceOrigin, operation: ServiceOperation| ServiceRequest {
            identity: ServiceIdentity {
                birth: ServiceBirth {
                    origin,
                    process: TaskKey {
                        id: TaskId::from_registry_allocation(NonZeroI32::new(2).unwrap()),
                        serial: TaskSerial::from_registry_allocation(NonZeroU64::new(1).unwrap()),
                    },
                    thread: EntryThreadGeneration::from_raw(1),
                    record: RecordRef::PLACEHOLDER,
                    mm: child_mm,
                },
                execution: SnapshotGeneration::from_raw(1),
                sequence: NonZeroU64::new(1).unwrap(),
            },
            operation,
            fault_sequence: None,
        };
        let payload_desc = ExecPayloadDescriptor::checked(
            GuestVa::new(0x1000),
            GuestLen::new(64),
            NativeOrdinal::new(221),
        )
        .unwrap();
        let arm_payload = sealed(
            native_exec_payload(ExecCall::Execve, "/bin/arm-helper"),
            0,
            "/",
        );
        let x86_payload = sealed(
            native_exec_payload(ExecCall::Execve, "/bin/x86-helper"),
            0,
            "/",
        );

        // Positive: prepares target GuestArch independent of the host ISA.
        let good_req = make_request(
            ServiceOrigin::Descendant,
            ServiceOperation::Exec {
                capability: cap.id,
                payload: payload_desc,
            },
        );
        let arm_prepared =
            prepare_native_guest_exec::<carrick_hal::aarch64_arch::Aarch64GuestArch>(
                &dispatcher,
                good_req,
                &arm_payload,
                successor,
            )
            .expect("prepare AArch64 child exec on any host");
        assert_eq!(arm_prepared.address_space.entry(), 0x400000);
        assert_eq!(arm_prepared.executable.display_path(), "/bin/arm-helper");
        // Non-HVF carriers do not stamp per-process `vvar` offsets onto native
        // child exec successors, so AArch64 child exec must attach the
        // syscall-backed no-fastpaths vDSO (preserving `__kernel_rt_sigreturn`
        // without reading an uncalibrated zero `vvar`).
        let arm_vdso = arm_prepared
            .address_space
            .regions()
            .iter()
            .find(|region| region.start == carrick_mem::vdso::LINUX_VDSO_BASE)
            .expect("AArch64 child exec vDSO region")
            .bytes();
        let no_fastpaths = carrick_mem::vdso::vdso_image_bytes_without_fastpaths();
        assert_eq!(
            &arm_vdso[..no_fastpaths.len()],
            no_fastpaths.as_slice(),
            "native child exec without vvar calibration must use no-fastpaths vDSO"
        );
        let x86_prepared = prepare_native_guest_exec::<carrick_hal::x8664_arch::X8664GuestArch>(
            &dispatcher,
            good_req,
            &x86_payload,
            successor_x86,
        )
        .expect("prepare x86_64 child exec on any host");
        assert_eq!(x86_prepared.address_space.entry(), 0x400000);
        assert_eq!(x86_prepared.executable.display_path(), "/bin/x86-helper");

        // Negative: wrong ELF machine for the requested GuestArch -> ENOEXEC (8).
        let wrong_arch = prepare_native_guest_exec::<carrick_hal::aarch64_arch::Aarch64GuestArch>(
            &dispatcher,
            good_req,
            &x86_payload,
            successor,
        );
        assert_eq!(
            wrong_arch.err().map(|code| code.raw()),
            Some(crate::linux_abi::LINUX_ENOEXEC.get() as u32),
            "target GuestArch must refuse foreign ELF machine"
        );

        // Negative: non-Exec operation -> UNROUTED_EXEC.
        let non_exec = make_request(
            ServiceOrigin::Descendant,
            ServiceOperation::Crossing {
                ordinal: NativeOrdinal::new(221),
            },
        );
        assert_eq!(
            prepare_native_guest_exec::<carrick_hal::aarch64_arch::Aarch64GuestArch>(
                &dispatcher,
                non_exec,
                &arm_payload,
                successor,
            )
            .err(),
            Some(carrick_hal::native_exec::UNROUTED_EXEC)
        );

        // A child's preparation carries no root load.
        assert!(arm_prepared.root.is_none());

        // The run root (`Initial`) resolves under its own retained
        // filesystem authority (#4225): its request crosses unsealed, and
        // its preparation carries the Kernel half its settlement commits.
        let initial_req = make_request(
            ServiceOrigin::Initial,
            ServiceOperation::Exec {
                capability: cap.id,
                payload: payload_desc,
            },
        );
        let root_prepared =
            prepare_native_guest_exec::<carrick_hal::aarch64_arch::Aarch64GuestArch>(
                &dispatcher,
                initial_req,
                &native_exec_payload(ExecCall::Execve, "/bin/arm-helper"),
                successor_root,
            )
            .expect("prepare the run root's AArch64 exec");
        assert_eq!(root_prepared.address_space.entry(), 0x400000);
        assert_eq!(root_prepared.executable.display_path(), "/bin/arm-helper");
        let identity = root_prepared.root.expect("the root's Kernel half").identity;
        assert_eq!(identity.path, "/bin/arm-helper");
        assert!(identity.binfmt_argv.is_none());
        // A sealed request is never the root's: a counted ENOSYS, not a
        // resolution under another task's access.
        assert_eq!(
            prepare_native_guest_exec::<carrick_hal::aarch64_arch::Aarch64GuestArch>(
                &dispatcher,
                initial_req,
                &arm_payload,
                successor,
            )
            .err()
            .map(|code| code.raw()),
            Some(crate::linux_abi::LINUX_ENOSYS.get() as u32)
        );

        // Negative: mismatched capability id -> UNROUTED_EXEC.
        let wrong_cap_raw = cap.id.raw().get().wrapping_add(1).max(1);
        let wrong_cap = ExecCapabilityId::new(NonZeroU64::new(wrong_cap_raw).unwrap());
        let bad_cap_req = make_request(
            ServiceOrigin::Descendant,
            ServiceOperation::Exec {
                capability: wrong_cap,
                payload: payload_desc,
            },
        );
        assert_eq!(
            prepare_native_guest_exec::<carrick_hal::aarch64_arch::Aarch64GuestArch>(
                &dispatcher,
                bad_cap_req,
                &arm_payload,
                successor,
            )
            .err(),
            Some(carrick_hal::native_exec::UNROUTED_EXEC)
        );
    }
}
