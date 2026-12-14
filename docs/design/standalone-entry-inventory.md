# Standalone Entry-Point Inventory (#3948 L9a / #3954)

This document records the cross-build inventory of every live standalone VMM
binary and single-process runner in the workspace, its current callers, its
replacement on the neutral executor path (#3948), and its retirement plan
(L9b / #1094 and L9a-2 / #3976).

## Live targets and standalone binaries

| Entry point | Target triple | Cross-build verification | Current callers | Replacement on #3948 neutral executor | Retirement plan |
|---|---|---|---|---|---|
| `crates/carrick-vmm-kvm/src/main.rs` (`run_elf_kvm`, ARM) | `aarch64-unknown-linux-gnu` | `cargo check --locked --target aarch64-unknown-linux-gnu -p carrick-vmm-kvm --bins` (exit 0) | Standalone `carrick-vmm-kvm run-elf` on Linux arm64 (`just musl-record`, manual bring-up against `crates/carrick-vmm-kvm/fixtures/hello-aarch64/` built by `just build-fixture`); 0 in-tree Rust test callers | `Aarch64EngineCore<KvmAarch64Vmm>` -> neutral executor `IsaLeaf` / `CarrierCpu` | Keep as compile-only `seam` until L9b (#1094) records live KVM ARM boot/stop/teardown evidence and retires standalone `run_elf_kvm` |
| `crates/carrick-vmm-kvm/src/main.rs` (`run_elf_kvm_x86`, x86_64) | `x86_64-unknown-linux-gnu` | `cargo check --locked --target x86_64-unknown-linux-gnu -p carrick-vmm-kvm --bins` (exit 0) | `crates/carrick-vmm-kvm/tests/cpuid_v3_kvm.rs` (`kvm_run_elf_guest_sees_pinned_x86_64_v3_cpuid_and_executes_v3_isa`), `crates/carrick-vmm-kvm/tests/live_vcpu_x86.rs` (`test_m01_syscall_round_trip`, `test_m2_musl_static_hello`), `just musl-record`, `crates/carrick-conformance-next/tests/fixtures/x86-va-ceiling/README.md` | Production `carrick run` via `carrick-runtime::vcpu_loop::executor::cpl0` + `carrick-x86-cpl0-host` | Retire in L9b (#1094) once `cpuid_v3_kvm.rs` (`kvm_run_elf_guest_sees_pinned_x86_64_v3_cpuid_and_executes_v3_isa` -> migrate to production `carrick run` / `carrick-runtime::vcpu_loop::executor::cpl0` + `carrick-x86-cpl0-host`), `live_vcpu_x86.rs`, and `just musl-record` move off standalone `carrick-vmm-kvm` / `X86EngineCore<KvmVmm>` |
| `crates/carrick-vmm-bhyve/src/main.rs` (`run_elf_bhyve`) | `x86_64-unknown-freebsd` | `cargo check --locked --target x86_64-unknown-freebsd -p carrick-vmm-bhyve --all-targets` (exit 0) | Standalone `carrick-vmm-bhyve run-elf` (manual bring-up against `crates/carrick-vmm-bhyve/fixtures/hello-x86_64/`); 0 in-tree Rust test callers (`carrick-runtime` `platform-freebsd` calls the separate `run_elf_bhyve_dispatch` dispatcher) | Neutral executor traits (`platform-freebsd` via `carrick-runtime`) | Move as compile-only `seam` in L9b (#1094), keeping existing caller until live FreeBSD boot/stop/teardown evidence is captured |
| `crates/carrick-vmm-nvmm/src/main.rs` (`run_elf_nvmm`) | `x86_64-unknown-netbsd` | `cargo check --locked --target x86_64-unknown-netbsd -p carrick-vmm-nvmm --all-targets` (exit 0) | Standalone `carrick-vmm-nvmm run-elf` and `crates/carrick-vmm-nvmm/tests/live_nvmm_x86.rs` (`hello_runs_to_zero`); `crates/carrick-runtime/tests/live_nvmm_x86.rs` calls the separate `run_elf_nvmm_dispatch` runtime dispatcher | Neutral executor traits (`platform-netbsd` via `carrick-runtime`) | Move as compile-only `seam` in L9b (#1094), migrating `crates/carrick-vmm-nvmm/tests/live_nvmm_x86.rs` (`hello_runs_to_zero`) once live NetBSD boot/stop/teardown evidence is captured |
| Soft A64 root | Linux arm64 native and portable executor tests | Hosted x86_64 and Linux arm64 | All root runs use the pool. Bare seats only check dispatch admission. | `carrick_runtime::vcpu_loop::executor::carrier::soft_a64::run_soft_a64_root` | #3976 removes the standalone runner, its loaded lane and boot-time initial image publication. |

## Dead code retired in L9a (#3954)

- `crates/carrick-vmm-bhyve/src/vmm.rs`: deleted the dead `#[cfg(target_arch = "aarch64")]` `impl HvVm for BhyveVm`, `impl HvVcpu for BhyveVcpu`, `struct VmExit`, `reg_id`, `sysreg_id`, and `VM_REG_GUEST_*` / `VM_EXITCODE_*` constants. Because `crates/carrick-vmm-bhyve/src/lib.rs` gates the entire crate on `#![cfg(all(target_os = "freebsd", target_arch = "x86_64"))]`, those blocks never compiled on any target.

## Soft A64 root migration

| File | Site count & functions | Status | Notes |
|---|---|---|---|
| `crates/carrick-softcpu-aarch64-host/tests/soft_fork_refusal.rs` | 1 site (`run_rootfs`) | **Ported (#3954)** | Calls `run_soft_a64_root(&config, None)` and asserts `metrics.executor_entries > 0` |
| `crates/carrick-softcpu-aarch64-host/tests/soft_pipe_readiness.rs` | 1 site (`soft_root_pipe_readiness_timeouts_match_the_native_oracle` via `run_production_soft_root`) | **Ported (#3954)** | Calls `run_soft_a64_root(&config, None)` on Linux arm64 and asserts `metrics.executor_entries > 0` |
| `crates/carrick-softcpu-aarch64-host/tests/soft_topology.rs` | 1 site (`boot_and_check` via `run_production_soft_root`) | **Ported (#3954)** | Calls `run_soft_a64_root(&config, None)` on Linux arm64 and asserts `metrics.executor_entries > 0` |
| `crates/carrick-softcpu-aarch64-host/tests/boot_probe.rs` (plain sites) | 6 sites (`run_hello_via_hvc2_dispatch`, `run_alias_fixture`, `run_default_sigsegv_alias_fixture`, `soft_cpu_runs_dynamic_cpython_through_production_dispatch`, `soft_run_resolves_the_pip_row_and_runs_its_python_through_production_dispatch`, `soft_cpu_cpython_sched_getaffinity_succeeds_through_production_dispatch`, all via `run_production_soft_root`) | **Ported (#3954)** | Calls `run_soft_a64_root(&config, None)` and asserts `metrics.executor_entries > 0` |
| `crates/carrick-softcpu-aarch64-host/tests/boot_probe.rs` (setup-hook site) | 1 site (`soft_cpu_runs_dynamic_glibc_hello_with_published_root_lifecycle_through_production_dispatch`) | **Ported (#3976)** | Sample root publication before pool entry |
| `soft_zone.rs` | 4 sites | **Ported (#3976)** | Prepare host watchers before entry and force the odd record window around pool signal ingress |
| `soft_high_va.rs`, `soft_dispatch_witness.rs` | 1 and 26 sites respectively | **Ported (#3976)** | Supply a portable block executor and install the EL1 stub before entry |
