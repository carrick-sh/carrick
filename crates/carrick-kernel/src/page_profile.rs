//! Backend selection + page-geometry plumbing for a run.

use crate::run_result::RuntimeError;
use carrick_spec::{
    BackendCapabilities, ExecBackendRequest, HostOs, Platform, RunSpec, VcpuBackendRequest,
};

pub use carrick_mem::page_geometry::DEFAULT_LINUX_PAGE_SIZE;
pub use carrick_mem::page_geometry::{
    HostPageState, MappingPolicyDecision, MixedPageReason, PageBacking, PageGeometry, PagePerms,
    SubpageState, classify_host_page_state, decide_linux4k_on_16k_mapping,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionPlan {
    pub backend: ExecutionBackend,
    pub page_geometry: PageGeometry,
    pub diagnostics: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutionBackend {
    HvfAarch64,
    SoftAarch64,
    KvmX86Cpl0,
    SoftX86Cpl0,
}

impl ExecutionBackend {
    pub const fn is_x86_cpl0(self) -> bool {
        matches!(self, Self::KvmX86Cpl0 | Self::SoftX86Cpl0)
    }

    /// Backends whose `Runtime::prepare` constructs the dispatcher directly
    /// inside the prepared launch `Container`
    /// (`SyscallDispatcher::with_prepared_launch`).
    pub const fn uses_prepared_launch(self) -> bool {
        matches!(
            self,
            Self::KvmX86Cpl0 | Self::SoftX86Cpl0 | Self::SoftAarch64
        )
    }
}

#[cfg_attr(
    any(target_os = "linux", target_os = "freebsd", target_os = "netbsd"),
    allow(dead_code)
)]
pub fn resolve_execution_plan(spec: &RunSpec) -> Result<ExecutionPlan, RuntimeError> {
    resolve_execution_plan_for_request_for_host(
        spec.platform,
        spec.exec_backend,
        spec.vcpu,
        BackendCapabilities::current(),
        host_kvm_device_present(),
        host_page_size(),
    )
}

pub fn resolve_execution_plan_for_request(
    platform: Platform,
    exec_backend: ExecBackendRequest,
) -> Result<ExecutionPlan, RuntimeError> {
    resolve_execution_plan_for_request_for_host(
        platform,
        exec_backend,
        VcpuBackendRequest::Auto,
        BackendCapabilities::current(),
        host_kvm_device_present(),
        host_page_size(),
    )
}

#[cfg(test)]
fn resolve_execution_plan_for_host(
    spec: &RunSpec,
    host_caps: BackendCapabilities,
    kvm_device_present: bool,
    host_page_size: u64,
) -> Result<ExecutionPlan, RuntimeError> {
    resolve_execution_plan_for_request_for_host(
        spec.platform,
        spec.exec_backend,
        spec.vcpu,
        host_caps,
        kvm_device_present,
        host_page_size,
    )
}

/// Auto chooses soft ONLY for absent hypervisor capability (`ENOENT` on
/// `/dev/kvm`), never after a permission, busy, or other hardware error
/// (#1486, `docs/design/soft-x86-cpl0-bringup.md`).
#[cfg(any(test, target_os = "linux"))]
fn kvm_device_present_from_metadata<T>(metadata: std::io::Result<T>) -> bool {
    !matches!(metadata, Err(error) if error.kind() == std::io::ErrorKind::NotFound)
}

fn host_kvm_device_present() -> bool {
    #[cfg(target_os = "linux")]
    {
        kvm_device_present_from_metadata(carrick_host::host_facts::kvm_device_status())
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

fn resolve_execution_plan_for_request_for_host(
    platform: Platform,
    exec_backend: ExecBackendRequest,
    vcpu: VcpuBackendRequest,
    host_caps: BackendCapabilities,
    kvm_device_present: bool,
    _host_page_size: u64,
) -> Result<ExecutionPlan, RuntimeError> {
    match exec_backend {
        ExecBackendRequest::HvPatch => {
            if host_caps.host_os == HostOs::Linux
                && host_caps.host_isa == Platform::Amd64
                && platform == Platform::Amd64
            {
                let backend = match vcpu {
                    VcpuBackendRequest::Hardware => ExecutionBackend::KvmX86Cpl0,
                    VcpuBackendRequest::Soft => ExecutionBackend::SoftX86Cpl0,
                    VcpuBackendRequest::Auto => {
                        if kvm_device_present {
                            ExecutionBackend::KvmX86Cpl0
                        } else {
                            ExecutionBackend::SoftX86Cpl0
                        }
                    }
                };
                return Ok(ExecutionPlan {
                    backend,
                    page_geometry: PageGeometry {
                        host_page_size: DEFAULT_LINUX_PAGE_SIZE,
                        linux_page_size: DEFAULT_LINUX_PAGE_SIZE,
                        native_profile: None,
                    },
                    diagnostics: Vec::new(),
                });
            }
            if host_caps.host_os == HostOs::Linux
                && host_caps.host_isa == Platform::Aarch64
                && platform == Platform::Aarch64
            {
                let backend = match vcpu {
                    VcpuBackendRequest::Soft => ExecutionBackend::SoftAarch64,
                    VcpuBackendRequest::Hardware => {
                        return Err(RuntimeError::Unsupported(
                            "hardware vCPU (KVM) is not wired to production Linux/AArch64 runs yet; pass --vcpu soft"
                                .into(),
                        ));
                    }
                    VcpuBackendRequest::Auto => {
                        if kvm_device_present {
                            return Err(RuntimeError::Unsupported(
                                "hardware hypervisor (/dev/kvm) is present or errored on Linux/AArch64, and KVM is not wired to production Linux/AArch64 runs yet; auto does not silently fall back to soft (pass --vcpu soft)"
                                    .into(),
                            ));
                        }
                        ExecutionBackend::SoftAarch64
                    }
                };
                return Ok(ExecutionPlan {
                    backend,
                    page_geometry: PageGeometry {
                        host_page_size: DEFAULT_LINUX_PAGE_SIZE,
                        linux_page_size: DEFAULT_LINUX_PAGE_SIZE,
                        native_profile: None,
                    },
                    diagnostics: Vec::new(),
                });
            }
            if host_caps.host_os != HostOs::Macos
                || host_caps.host_isa != Platform::Aarch64
                || platform != Platform::Aarch64
            {
                return Err(RuntimeError::Unsupported(format!(
                    "hvpatch requires macOS/AArch64 host and AArch64 guest; got host={:?}/{:?} guest={platform:?}",
                    host_caps.host_os, host_caps.host_isa
                )));
            }
            if vcpu == VcpuBackendRequest::Soft {
                return Err(RuntimeError::Unsupported(
                    "soft vCPU is not wired to production macOS/AArch64 runs yet".into(),
                ));
            }
            Ok(ExecutionPlan {
                backend: ExecutionBackend::HvfAarch64,
                page_geometry: PageGeometry {
                    host_page_size: DEFAULT_LINUX_PAGE_SIZE,
                    linux_page_size: DEFAULT_LINUX_PAGE_SIZE,
                    native_profile: None,
                },
                diagnostics: Vec::new(),
            })
        }
    }
}

/// The host's own page size: the granule a host file view lands on, and
/// therefore the modulus a demand-paged private file mapping's guest address
/// must be congruent to its file offset under.
pub(crate) fn host_page_size() -> u64 {
    let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if size > 0 {
        size as u64
    } else {
        DEFAULT_LINUX_PAGE_SIZE
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use camino::Utf8PathBuf;
    use carrick_mem::page_geometry::DARWIN_NATIVE_PAGE_SIZE;
    use carrick_spec::Platform;

    fn spec_with_platform(
        platform: carrick_spec::Platform,
        exec_backend: ExecBackendRequest,
    ) -> RunSpec {
        spec_with_platform_and_vcpu(platform, exec_backend, VcpuBackendRequest::Auto)
    }

    fn spec_with_platform_and_vcpu(
        platform: carrick_spec::Platform,
        exec_backend: ExecBackendRequest,
        vcpu: VcpuBackendRequest,
    ) -> RunSpec {
        RunSpec {
            arm_ring_first: Default::default(),
            process: carrick_spec::ProcessSpec {
                executable: "/bin/sh".to_string(),
                argv: vec!["/bin/sh".to_string()],
                envp: Vec::new(),
                cwd: Some(Utf8PathBuf::from("/")),
                tty: false,
                stdio: carrick_spec::StdioMode::Inherit,
                uid: carrick_abi::NsUid::ROOT,
                gid: carrick_abi::NsGid::ROOT,
                initial_identity: carrick_spec::InitialIdentity::Resolved,
                pid: carrick_spec::PidMode::Private,
            },
            mounts: carrick_spec::MountSpec {
                rootfs_layers: Vec::new(),
                fs_backend: carrick_spec::FsBackendKind::Host,
                mounts: Vec::new(),
            },
            network: carrick_spec::NetworkSpec {
                namespace: carrick_spec::NetworkNamespaceSpec::default(),
                extra_hosts: Vec::new(),
                hostname: None,
            },
            resources: carrick_spec::ResourceSpec {
                max_traps: 100,
                debug_state_path: None,
            },
            security: carrick_spec::SecuritySpec {
                seccomp_policy: carrick_spec::SeccompPolicy::ContainerDefault,
                cap_add: Vec::new(),
            },
            platform,
            exec_backend,
            vcpu,
        }
    }

    fn spec(exec_backend: ExecBackendRequest) -> RunSpec {
        spec_with_platform(carrick_spec::Platform::Aarch64, exec_backend)
    }

    fn caps(host_os: HostOs, host_isa: Platform) -> BackendCapabilities {
        BackendCapabilities { host_os, host_isa }
    }

    #[test]
    fn hvpatch_request_uses_linux_geometry_on_macos_aarch64() {
        let plan = resolve_execution_plan_for_host(
            &spec(ExecBackendRequest::HvPatch),
            caps(HostOs::Macos, Platform::Aarch64),
            false,
            DARWIN_NATIVE_PAGE_SIZE,
        )
        .expect("macOS/AArch64 hvpatch plan");

        assert_eq!(plan.page_geometry.host_page_size, DEFAULT_LINUX_PAGE_SIZE);
        assert_eq!(plan.page_geometry.linux_page_size, DEFAULT_LINUX_PAGE_SIZE);
        assert_eq!(plan.page_geometry.native_profile, None);
        assert_eq!(plan.backend, ExecutionBackend::HvfAarch64);
    }

    #[test]
    fn linux_amd64_cpl0_plan_uses_linux_geometry() {
        let plan = resolve_execution_plan_for_host(
            &spec_with_platform(Platform::Amd64, ExecBackendRequest::HvPatch),
            caps(HostOs::Linux, Platform::Amd64),
            true,
            DEFAULT_LINUX_PAGE_SIZE,
        )
        .expect("Linux x86_64 shared CPL0 plan");
        assert_eq!(plan.page_geometry.host_page_size, DEFAULT_LINUX_PAGE_SIZE);
        assert_eq!(plan.page_geometry.linux_page_size, DEFAULT_LINUX_PAGE_SIZE);
        assert_eq!(plan.page_geometry.native_profile, None);
        assert_eq!(plan.backend, ExecutionBackend::KvmX86Cpl0);
    }

    #[test]
    fn linux_amd64_vcpu_selection_respects_hardware_soft_and_auto() {
        let linux_amd64 = caps(HostOs::Linux, Platform::Amd64);
        // Explicit soft selects SoftX86Cpl0 even when /dev/kvm is present.
        let soft = resolve_execution_plan_for_host(
            &spec_with_platform_and_vcpu(
                Platform::Amd64,
                ExecBackendRequest::HvPatch,
                VcpuBackendRequest::Soft,
            ),
            linux_amd64,
            true,
            DEFAULT_LINUX_PAGE_SIZE,
        )
        .expect("soft vCPU plan");
        assert_eq!(soft.backend, ExecutionBackend::SoftX86Cpl0);

        // Explicit hardware selects KvmX86Cpl0 even when /dev/kvm is absent.
        let hardware = resolve_execution_plan_for_host(
            &spec_with_platform_and_vcpu(
                Platform::Amd64,
                ExecBackendRequest::HvPatch,
                VcpuBackendRequest::Hardware,
            ),
            linux_amd64,
            false,
            DEFAULT_LINUX_PAGE_SIZE,
        )
        .expect("hardware vCPU plan");
        assert_eq!(hardware.backend, ExecutionBackend::KvmX86Cpl0);

        // Auto selects SoftX86Cpl0 ONLY when /dev/kvm is absent (ENOENT).
        let auto_absent = resolve_execution_plan_for_host(
            &spec_with_platform_and_vcpu(
                Platform::Amd64,
                ExecBackendRequest::HvPatch,
                VcpuBackendRequest::Auto,
            ),
            linux_amd64,
            kvm_device_present_from_metadata::<()>(Err(std::io::Error::from(
                std::io::ErrorKind::NotFound,
            ))),
            DEFAULT_LINUX_PAGE_SIZE,
        )
        .expect("auto without /dev/kvm selects soft");
        assert_eq!(auto_absent.backend, ExecutionBackend::SoftX86Cpl0);

        // Auto NEVER falls back to soft after a permission or other open error.
        for kind in [
            std::io::ErrorKind::PermissionDenied,
            std::io::ErrorKind::ResourceBusy,
            std::io::ErrorKind::Other,
        ] {
            let auto_err = resolve_execution_plan_for_host(
                &spec_with_platform_and_vcpu(
                    Platform::Amd64,
                    ExecBackendRequest::HvPatch,
                    VcpuBackendRequest::Auto,
                ),
                linux_amd64,
                kvm_device_present_from_metadata::<()>(Err(std::io::Error::from(kind))),
                DEFAULT_LINUX_PAGE_SIZE,
            )
            .expect("auto keeps KVM on non-ENOENT metadata error");
            assert_eq!(
                auto_err.backend,
                ExecutionBackend::KvmX86Cpl0,
                "auto must not fall back to soft on {kind:?}"
            );
        }
    }

    #[test]
    fn linux_aarch64_vcpu_selection_respects_hardware_soft_and_auto() {
        let linux_aarch64 = caps(HostOs::Linux, Platform::Aarch64);
        // Explicit soft selects soft A64 even when /dev/kvm is present.
        let soft = resolve_execution_plan_for_host(
            &spec_with_platform_and_vcpu(
                Platform::Aarch64,
                ExecBackendRequest::HvPatch,
                VcpuBackendRequest::Soft,
            ),
            linux_aarch64,
            true,
            DEFAULT_LINUX_PAGE_SIZE,
        )
        .expect("soft vCPU plan on Linux/AArch64");
        assert_eq!(soft.page_geometry.host_page_size, DEFAULT_LINUX_PAGE_SIZE);
        assert_eq!(soft.page_geometry.linux_page_size, DEFAULT_LINUX_PAGE_SIZE);
        assert_eq!(soft.page_geometry.native_profile, None);
        assert_eq!(soft.backend, ExecutionBackend::SoftAarch64);
        assert!(!soft.backend.is_x86_cpl0());
        assert!(soft.backend.uses_prepared_launch());

        // Auto selects soft ONLY when /dev/kvm is absent (ENOENT).
        let auto_absent = resolve_execution_plan_for_host(
            &spec_with_platform_and_vcpu(
                Platform::Aarch64,
                ExecBackendRequest::HvPatch,
                VcpuBackendRequest::Auto,
            ),
            linux_aarch64,
            kvm_device_present_from_metadata::<()>(Err(std::io::Error::from(
                std::io::ErrorKind::NotFound,
            ))),
            DEFAULT_LINUX_PAGE_SIZE,
        )
        .expect("auto without /dev/kvm selects soft on Linux/AArch64");
        assert_eq!(auto_absent.backend, ExecutionBackend::SoftAarch64);

        // Explicit hardware refuses on Linux/AArch64 (KVM not wired yet).
        for present in [false, true] {
            let err = resolve_execution_plan_for_host(
                &spec_with_platform_and_vcpu(
                    Platform::Aarch64,
                    ExecBackendRequest::HvPatch,
                    VcpuBackendRequest::Hardware,
                ),
                linux_aarch64,
                present,
                DEFAULT_LINUX_PAGE_SIZE,
            )
            .expect_err("hardware vCPU must refuse on Linux/AArch64");
            assert!(matches!(err, RuntimeError::Unsupported(_)), "{err}");
        }

        // Auto NEVER falls back to soft when /dev/kvm exists or returns a
        // non-ENOENT error (permission denied, busy, other).
        for meta in [
            Ok(()),
            Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied)),
            Err(std::io::Error::from(std::io::ErrorKind::ResourceBusy)),
            Err(std::io::Error::from(std::io::ErrorKind::Other)),
        ] {
            let err = resolve_execution_plan_for_host(
                &spec_with_platform_and_vcpu(
                    Platform::Aarch64,
                    ExecBackendRequest::HvPatch,
                    VcpuBackendRequest::Auto,
                ),
                linux_aarch64,
                kvm_device_present_from_metadata(meta),
                DEFAULT_LINUX_PAGE_SIZE,
            )
            .expect_err(
                "auto must not silently fall back to soft when /dev/kvm is present or errored",
            );
            assert!(matches!(err, RuntimeError::Unsupported(_)), "{err}");
        }
    }

    #[test]
    fn hvpatch_request_rejects_non_hvf_hosts_and_cross_isa_guests() {
        for (host_os, host_isa, guest) in [
            (HostOs::Linux, Platform::Aarch64, Platform::Amd64),
            (HostOs::Linux, Platform::Amd64, Platform::Aarch64),
            (HostOs::Macos, Platform::Amd64, Platform::Amd64),
            (HostOs::Macos, Platform::Aarch64, Platform::Amd64),
        ] {
            let error = resolve_execution_plan_for_host(
                &spec_with_platform(guest, ExecBackendRequest::HvPatch),
                caps(host_os, host_isa),
                false,
                DARWIN_NATIVE_PAGE_SIZE,
            )
            .expect_err("hvpatch must be scoped to macOS/AArch64 host and guest");
            assert!(
                error.to_string().contains("hvpatch requires macOS/AArch64"),
                "unexpected hvpatch capability error: {error}"
            );
        }
    }
}
