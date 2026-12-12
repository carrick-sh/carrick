# Standalone Entry-Point Inventory (#3948 L9a / #3954)

This document records the cross-build inventory of every live standalone VMM
binary and single-process runner in the workspace, its current callers, its
replacement on the neutral executor path (#3948), and its retirement plan
(L9b / #1094 and L9a-2 / #3976).

## Live targets and standalone binaries

| Entry point | Target triple | Cross-build verification | Current callers | Replacement on #3948 neutral executor | Retirement plan |
|---|---|---|---|---|---|
| `crates/carrick-vmm-kvm/src/main.rs` (`run_elf_kvm`, ARM) | `aarch64-unknown-linux-gnu` | `cargo check --locked --target aarch64-unknown-linux-gnu -p carrick-vmm-kvm --bins` (exit 0) | `just kvm-smoke`, `scripts/kvm-smoke-lima.sh`, `carrick-vmm-kvm/tests/` (ARM bring-up fixtures) | `Aarch64EngineCore<KvmAarch64Vmm>` -> neutral executor `IsaLeaf` / `CarrierCpu` | Keep as compile-only `seam` until L9b (#1094) moves callers and records live KVM ARM boot/stop/teardown evidence |
| `crates/carrick-vmm-kvm/src/main.rs` (`run_elf_kvm_x86`, x86_64) | `x86_64-unknown-linux-gnu` | `cargo check --locked --target x86_64-unknown-linux-gnu -p carrick-vmm-kvm --bins` (exit 0) | `crates/carrick-vmm-kvm/tests/live_vcpu_x86.rs`, `just musl-record`, `x86-va-ceiling` fixture | Production `carrick run` via `carrick-runtime::vcpu_loop::executor::cpl0` + `carrick-x86-cpl0-host` | Retire in L9b (#1094) once `live_vcpu_x86.rs` and `just musl-record` move off `X86EngineCore<KvmVmm>` |
| `crates/carrick-vmm-bhyve/src/main.rs` (`run_elf_bhyve`) | `x86_64-unknown-freebsd` | `cargo check --locked --target x86_64-unknown-freebsd -p carrick-vmm-bhyve --all-targets` (exit 0) | FreeBSD standalone bring-up (`bhyve-*` fixtures) and `carrick-runtime` (`platform-freebsd`) | Neutral executor traits (`platform-freebsd` via `carrick-runtime`) | Move as compile-only `seam` in L9b (#1094), keeping existing caller until live FreeBSD boot/stop/teardown evidence is captured |
| `crates/carrick-vmm-nvmm/src/main.rs` (`run_elf_nvmm`) | `x86_64-unknown-netbsd` | `cargo check --locked --target x86_64-unknown-netbsd -p carrick-vmm-nvmm --all-targets` (exit 0) | `crates/carrick-vmm-nvmm/tests/live_nvmm_x86.rs`, `crates/carrick-runtime/tests/live_nvmm_x86.rs` | Neutral executor traits (`platform-netbsd` via `carrick-runtime`) | Move as compile-only `seam` in L9b (#1094), keeping existing caller until live NetBSD boot/stop/teardown evidence is captured |
| `carrick-softcpu-aarch64-host::run_single_process*` & `SoftRootLane` (`runner.rs:2425-2866`) | `aarch64-unknown-linux-gnu` (native), `x86_64-unknown-linux-gnu` (portable executor tests) | Hosted `x86_64` unit/integration suite + hosted Linux `aarch64` `soft-a64-dispatch.yml` | **Zero production callers** (`carrick debug soft-run` uses `run_soft_a64_root`). 4 of 7 test files ported to `run_soft_a64_root` in #3954; 3 remaining files + `boot_probe.rs:2341` tracked in #3976 | `carrick_runtime::vcpu_loop::executor::carrier::soft_a64::run_soft_a64_root` (shared `CarrierExecutor` pool) | Delete `SoftRootLane` and `run_single_process*` in #3976 once the remaining 3 hook/custom-executor test files and `boot_probe.rs:2341` move (blocked on #3959 and #3960; director retirement approval recorded on #3954) |

## Dead code retired in L9a (#3954)

- `crates/carrick-vmm-bhyve/src/vmm.rs`: deleted the dead `#[cfg(target_arch = "aarch64")]` `impl HvVm for BhyveVm`, `impl HvVcpu for BhyveVcpu`, `struct VmExit`, `reg_id`, `sysreg_id`, and `VM_REG_GUEST_*` / `VM_EXITCODE_*` constants. Because `crates/carrick-vmm-bhyve/src/lib.rs:26` gates the entire crate on `#![cfg(all(target_os = "freebsd", target_arch = "x86_64"))]`, those blocks never compiled on any target.

## Soft A64 `run_single_process` migration split

| File | Status | Notes |
|---|---|---|
| `crates/carrick-softcpu-aarch64-host/tests/soft_fork_refusal.rs` | **Ported (#3954)** | Calls `run_soft_a64_root(&config, None)` and asserts `metrics.executor_entries > 0` |
| `crates/carrick-softcpu-aarch64-host/tests/soft_pipe_readiness.rs` | **Ported (#3954)** | Calls `run_soft_a64_root(&config, None)` on Linux arm64 and asserts `metrics.executor_entries > 0` |
| `crates/carrick-softcpu-aarch64-host/tests/soft_topology.rs` | **Ported (#3954)** | Calls `run_soft_a64_root(&config, None)` on Linux arm64 and asserts `metrics.executor_entries > 0` |
| `crates/carrick-softcpu-aarch64-host/tests/boot_probe.rs` (6 plain sites: `:2245`, `:2541`, `:2655`, `:2838`, `:2936`, `:3295`) | **Ported (#3954)** | Calls `run_soft_a64_root(&config, None)` and asserts `metrics.executor_entries > 0` |
| `crates/carrick-softcpu-aarch64-host/tests/boot_probe.rs:2341` | **Tracked (#3976)** | Needs pre-entry `setup` hook on `run_soft_a64_root` (`sample_root_publication`) |
| `crates/carrick-softcpu-aarch64-host/tests/soft_zone.rs` (4 sites) | **Tracked (#3976)** | Needs pre-entry `setup` hook and `signal_publish_hook` (`SoftSignalPublishSite`) on `run_soft_a64_root` |
| `crates/carrick-softcpu-aarch64-host/tests/soft_high_va.rs`, `soft_dispatch_witness.rs` | **Tracked (#3976)** | Need generic custom `SpawnExecutor`, pre-entry `setup` hook, and compiling `soft_a64` on Linux `x86_64` |
