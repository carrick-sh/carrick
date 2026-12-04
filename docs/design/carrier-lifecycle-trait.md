# One neutral carrier lifecycle (#3592)

Status: design, phase 1. No production code changes with this note. The
director rules on it after an independent review by a different vendor. All
`file:line` references are at `origin/main` `e92fee4b08`, under `crates/`.
The round-2 sections (2.2.1, 2.3.1, 2.5.1, 2.8) cite `origin/main`
`213602942`. #3536 is cited at its head `3f21075d74`.
Line counts are production lines (test modules excluded) and approximate.

## What this decides

Four backends run the same guest kernel: HVF (AArch64), KVM x86 CPL0, soft
AArch64 and soft x86. Today each one carries its own copy of the carrier
lifecycle: create and destroy, executors, thread birth, fork and exec custody,
CPU count and teardown. A lifecycle fix therefore lands once per backend, and
this week's bugs sit in those gaps: #3352, #3585 and #3589.

The design has three parts:

1. **One profile, one topology.** Each backend declares what it implements as
   a typed `CarrierProfile` constant. One neutral function turns that profile
   plus host limits into `CarrierCapabilities`. No backend builds
   `CarrierCapabilities::new` itself, and no backend picks a CPU count.
2. **One executor over one CPU trait.** The runtime's `PersistentExecutor` gets
   a single generic implementation over a neutral `CarrierCpu` trait in
   `carrick-hal`. `CarrierCpu` is today's x86 `CarrierCpuBackend`, moved and
   widened. HVF and soft AArch64 implement it too. That deletes the second
   executor, `HvpatchPersistentExecutor`.
3. **One carrier VM ledger and one boot sequence.** #3536's
   `CarrierVmLedger`/`CarrierVmHandle` moves from `carrick-aarch64` to
   `carrick-hal`, with the stage-2 record set as an associated type, so x86
   teardown runs through the same protocol. Boot, peer start and worker
   handoff become one neutral sequence over `CarrierBackend`.

Backends then implement only ISA and host mechanics: register images, the
run call, kicks, VM and vCPU creation calls, page-table and image installs.

### Round 2 (director ruling on #3594, 2026-12-04)

The director accepted the direction and required four amendments before S1
starts. Each is now a section of this note:

| Amendment | Where | Summary |
|---|---|---|
| 1. A capability constructor that the topology can call and backends can't | 2.2.1 | Rust has no friend crates, so there are two layers. The only safe mint is private inside `carrick-hal`; backends reach only "derive and stamp from measured or compiled inputs". The lower record constructor becomes `unsafe`, and its callers are a new zero-ceiling authority-debt family outside the mint and the slot codec. |
| 2. A named host release source for `Contended`, with its enrol, probe-once and rerun operation | 2.8 | There are two arena sources: the permit budget, and Hypervisor.framework VM capacity (`vm_slots`, made a true residency ledger). A release epoch is woken through `carrick-host::shared_word`. Holder exit is observed by a register-then-verify exit watch. The operation is release leases, enrol, probe once, park, rerun. The timed retry is deleted. Foreign-only capacity is a typed refusal, escalated to the director. |
| 3. Who arms and disarms the kick, and in what order | 2.3.1 | `arm_run_kick`/`disarm_run_kick` are kept. The executor owns them. A linear `ArmedKick` token (owning a kick-handle clone, borrowing nothing) orders arm, then the final checks, then `run`, and its drop disarms. |
| 4. #3589 conditional on its diagnosis; moved logic lands with its tests | 3, 4.3 | #3589's outcome is a table keyed on the diagnosis. The executor slices run S3a → S3b (soft A64 joins the shared executor) → S6 (soft A64 fork venue) → S3c (HVF moves, with every test of moved logic ported in the same PR). |

The #3536 round-5 ruling (`Destroying { Releasing { owner } }`;
`DestroyInFlight` is "not now") is folded into the ledger in 2.5.1.

## 1. Existing-mechanism inventory

Labels: **N** already neutral, **D** duplicated per backend (with drift
noted), **M** true ISA or host mechanics.

### 1.1 Carrier and VM create/destroy

| Backend | Path | Kind |
|---|---|---|
| HVF | `carrick-vmm-hvf/src/trap.rs:1139` `create_vm_with_admission` (~105 lines: `hv_vm_create`, GIC, `HV_NO_RESOURCES` retry); `gic.rs:213` `create_carrier_gic` | M |
| HVF | `trap/carrier_custody.rs:365` `CarrierVmCustody` (~1,400 lines; state machine :870–1066, destroy funnel :1698–1800). #3536 moves the state machine to `carrick-aarch64::carrier_custody` | D → N (aarch64-only) |
| HVF | bring-up `hvf_aarch64_engine.rs:490/499`; carrier-scoped globals `trap.rs:696–779` | M |
| KVM ARM | `carrick-vmm-kvm/src/kvm_aarch64_engine.rs:53–84` `bring_up` | D (same shape as HVF) |
| KVM x86 | `kvm.rs:1208` `KvmVm::create_empty` (VM, irqchip); `cpl0_boot.rs:1063–1306` `boot_bytes_inner` (~245 lines) | M (ioctls), D (shape) |
| x86 shared | `carrick-x86-cpl0-host/src/cpl0_boot.rs:9494` `prepare_boot`, `:9947` `install_boot_memory`, `:8716` `BootstrapCustody`, `:7256` `Cpl0HostCustody` | N (x86 only) |
| soft x86 | `carrick-vmm-soft/src/carrier.rs:308–471` `SoftCarrier::boot` (~165 lines) | D of KVM `boot_bytes_inner` |
| soft A64 | `carrick-softcpu-aarch64-host/src/facade.rs:3464–3552` `bring_up_with_executor` (~90 lines); process-global lease `runner.rs:360–392` | D (shape), M (soft stage 2) |
| Destroy | HVF `trap.rs:1021` `destroy_persistent_vm_at_carrier_exit`; x86 `Drop for Cpl0HostCustody` (`cpl0_boot.rs:7346`); `HvVm::destroy` is a no-op fd drop (`kvm.rs:1712`); soft A64 `Drop` impls (`facade.rs:229/709/748/3113`); soft x86 has no `Drop` and relies on field order (`cpl0_boot.rs:4757–4764`) | D, drifted: HVF has a typed destroy protocol, x86 and soft rely on drop order |

Neutral pieces already present: `CarrierVmGeneration`
(`carrick-core-abi/src/mm/custody.rs:9`), the runtime's carrier generation
(`carrick-runtime/src/carrier.rs:52`, an untyped counter), and
`VmLifecycleWindow::open` (`carrier.rs:572`).

### 1.2 vCPUs, executors and thread birth

| Backend | Path | Kind |
|---|---|---|
| Runtime | `vcpu_loop/executor/backend.rs:686/695` `PersistentExecutorFactory`/`PersistentExecutor` (22 methods); pool `executor/pool.rs:943`; worker `executor.rs:60` | N |
| HVF | `HvpatchPersistentExecutor<V: Aarch64PersistentCarrier>` (`backend.rs:1209–2136`, ~930 lines) over `carrick-aarch64/src/persistent.rs:29` `Aarch64PersistentCarrier` (~35 methods, HVF the only implementor) and `:291` `Aarch64ExecutorFactory` | D |
| x86 (KVM, soft) | `Cpl0PersistentExecutor` (`executor/cpl0.rs:1722–1935`, plus ~1,000 lines of binding and root exec in the same file) over `carrick-x86-cpl0-host/src/carrier_cpu.rs:97` `CarrierCpuBackend` (13 methods) and the custody machine `CarrierCpu<I>` (`:325`, ~750 lines) | D of the HVF executor; same role, independent evolution |
| Task binding | `PersistentTaskBinding` (`executor/binding.rs:41`) with two implementors, `HvpatchTaskBinding` (`binding.rs:124`) and `Cpl0TaskBinding` (`cpl0.rs:2175`); resolvers `binding.rs:1345` and `cpl0.rs:2233` | D |
| HVF vCPU | `trap/vcpu_admission.rs:924/964` (~500-line cross-process permit table `:347–620`); `trap/vcpu_topology.rs:92/199/301`; `gic.rs:309` | M |
| KVM x86 peers | `cpl0_boot.rs:867–931` `start_initial_peer`; `:733–785` `into_worker_parts` | M (registers), D (protocol) |
| soft x86 peers | `carrier.rs:539–600`, `:602–651` | D of KVM. Drift: a missing peer entry returns `Ok(())` on soft and fails on KVM; soft has no exit budget; soft skips KVM's root-task and initial-MM checks |
| soft A64 | `facade.rs:4356` `add_vcpu` works but is test-only; `build_sibling_builder`/`materialize_sibling` (`:4423/4434`) refuse; the runner runs only the root on the calling thread (`runner.rs:425–430`, `:1376`) | D (refusing) |
| Thread clone | HVF: task-only path, `carrick-aarch64/src/task_only.rs:752–932`. x86 CPL0: in ring, `carrick-x86/src/cpl0_lifecycle.rs:1145`. Runtime: `vcpu_loop/lifecycle.rs:93` `HvpatchCloneBackendOps` (HVF only) | D |

Drift worth naming: HVF refuses any vCPU created after the first run
(`trap/vcpu_topology.rs:49`, `CreateAfterFirstRun`), yet
`Aarch64Vmm::materialize_sibling` and HVF's `from_thread_spec`
(`trap/persistent_executor.rs:1194`) still describe one vCPU per sibling. In
practice HVF siblings run on fixed seats through the task-only path, which is
the `RingScheduled` model x86 uses. The `Siblings` label HVF publishes no
longer describes what it does.

### 1.3 Fork and vfork custody and park

- **Neutral:** fork, vfork and wait policy in `carrick-el1-linux`
  (`native_process_runtime.rs:6746` `vfork_suspend`, `:11485` `exit_group`) and
  `carrick-kernel/src/kernel/{clone_plan,continuation,scheduler}.rs`; fork-stock
  slot layout `carrick-hal/src/fork_stock.rs:553`; aarch64 fork custody
  `carrick-aarch64/src/fork.rs:10/22`, `owner_fork.rs`, `process_plan.rs`.
- **Duplicated host custody:** HVF `carrick-vmm-hvf/src/fork_stock.rs`
  (~510 lines, `ForkStockHostCustody`) versus x86
  `carrick-x86-cpl0-host/src/cpl0_anonymous.rs:1042–1662` (`boot_fork_stock`,
  `install_fork_stock`, `service_fork_stock`, `service_child_retire`). Both
  adapt the same `carrick_hal::fork_stock` records.
- **Three fork shapes for one concept:** `ThreadedEngine::{build,materialize,
  commit,rollback}_process_*` (`carrick-hal/src/threaded.rs:3862–3921`),
  `HvpatchProcessBackendOps` (`vcpu_loop/lifecycle.rs:240`), and the old x86
  engine lane's host-`fork` vfork (`kvm_x86_engine.rs:481–521`,
  `guest_setup.rs:388/398`).
- **Soft A64 has no venue:** `Aarch64Vmm` defaults refuse
  (`carrick-aarch64/src/vmm.rs:1587/1598`), and the runner fails closed on any
  fork outcome (`runner.rs:1911–1916`).

### 1.4 Exec rebuild

- **ARM:** `carrick-aarch64/src/engine.rs:5211` `execve_into` →
  `Aarch64Vmm::execve_rebuild` (`vmm.rs:1502`). HVF `trap/execve_rebuild.rs`
  (~2,590 lines) has two branches, persistent in place and the old "mature VMM"
  rebuild (`:2018–2040`), the only VM destroy outside carrier exit. Soft A64
  refuses (`facade.rs:4406`).
- **x86:** `cpl0_exec.rs` staging (`:610/814/865/913`),
  `Cpl0HostCustody::stage_native_exec` (`cpl0_boot.rs:1121`), runtime
  `executor/cpl0/root_exec.rs` (386 lines).
- **Kind:** D for the staging and settlement protocol (x86 `exec_service`
  against ARM `begin/apply/activate_exec_inventory`, `vmm.rs:943–969`); M for
  the page-table and image work.

### 1.5 CPU count and topology

The count is decided in five places, and the vCPU budget in five more:

| Site | Value |
|---|---|
| `carrick-kernel/src/kernel/scheduler.rs:2689` | `logical_cpu_count().clamp(1, MAX_GUEST_CPUS)` |
| `carrick-vmm-hvf/src/hvf_aarch64_engine.rs:494` | the same clamp, copied |
| `carrick-vmm-kvm/src/kvm_aarch64_engine.rs:65` | the same clamp, copied; no policy-count entry point |
| `carrick-x86/src/cpl0_entry.rs:19` `CPL0_CPU_COUNT = 2` | about 10 consumers, compiled into the guest via `#[path]` (`carrick-el1/src/isa/x86/context.rs:13`) |
| about 25 literal `2`s | KVM `cpl0_boot.rs:256/287/1102/1104/1182/1269/1272`, host `cpl0_boot.rs:1318–1341/4761–4776/7082/7109/7266/7304`, `carrier_interrupts.rs:58–65`, runtime `prepare.rs:757/971–975`, soft `carrier.rs:414/417/627/683` |

`MAX_GUEST_CPUS` is declared twice (`carrick-core/src/affinity.rs:7`,
`carrick-hal/src/scheduler.rs:21`). Budget drift: KVM ARM uses the CPU count,
HVF uses `hv_vm_get_max_vcpu_count` minus 4 (`trap/vcpu_gate.rs:46`) although
its comment says physical cores, soft A64 publishes 1 while `add_vcpu` can seat
more. The budget concept also exists in `GuestVmBackend::vcpu_budget`
(`vm_backend.rs:91–106`), its copy in `ThreadedEngine` (`threaded.rs:3926–3938`),
`VcpuScheduler::budget` (`vcpu_sched.rs:63`) and `ExecutorPoolConfig.vcpu_ceiling`.

`CarrierCapabilities::new` is called by every backend (HVF
`hvf_aarch64_engine.rs:519`, KVM ARM `:72`, KVM x86 `cpl0_boot.rs:1266`, soft
x86 `carrier.rs:411`, soft A64 `facade.rs:106`) and they publish it by two
routes (`carrick_aarch64::stamp_el1_carrier_capabilities`, `vmm.rs:83`, versus
`X86Cpl0Zone::publish_carrier_capabilities`).

### 1.6 Timers and kicks

All per-backend kick delivery is M and stays per backend:
`hv_vcpus_exit` (`carrick-vmm-hvf/src/vcpu_kick.rs:215`), KVM
`immediate_exit` plus a signal (`kvm/run_map.rs:130`, `kvm_kicker.rs:35`),
`KVM_SIGNAL_MSI` re-entry kicks, soft A64 seats (`facade.rs:2040–2136`), soft
x86 `ApicNode` (`apic.rs:544–730`). The guest xAPIC and GIC timers are M.

The kick *concept* is described eight times:
`VcpuKick` (`threaded.rs:119`), `VcpuRegistry::kick*` (`:364`),
`ExecutorKick` (`kernel/scheduler.rs:160`), `PersistentExecutor::hardware_kick`,
`Aarch64PersistentCarrier::persistent_hardware_kick`,
`CarrierCpuBackend::arm_run_kick`, `ProductionMemberCpu::queue_reentry_kick`
(`cpl0_boot.rs:10930`) and `HvVcpu::kick` (`hypervisor.rs:28`). The neutral
owned-kick and idle logic exists once for ARM (`carrick-aarch64/src/owed_kick.rs`)
and once for x86 (`ProductionCpuLease::run_idle_peer`, `cpl0_boot.rs:5335`).

### 1.7 Teardown

HVF: `trap/vcpu_topology.rs:192` `begin_carrier_vcpu_teardown` (from
`vcpu_loop/wait_wake.rs:1235`), `trap.rs:1021`, `trap/global_frame.rs:3187`,
signal-pump join (`vcpu_kick.rs:300–347`). x86: `CarrierCpu::reset_for_shutdown`
(`carrier_cpu.rs:1014`), `retire_exec_preparations_at_carrier_exit`
(`cpl0_boot.rs:7036`), `Drop for Cpl0HostCustody`. Runtime: the pool join after
`completed_rx.recv()` (`prepare.rs:1005`). D: two orderings that should be one.

### 1.8 Existing neutral traits and loops

| Trait or loop | Where | Used by |
|---|---|---|
| `GuestVmBackend` (8) | `carrick-hal/src/vm_backend.rs:67` | every `*Vmm` (HVF, KVM ARM/x86 engine lanes, bhyve, NVMM, soft A64) |
| `ThreadedEngine` (~90) | `carrick-hal/src/threaded.rs:3305` | `Aarch64EngineCore`, `X86EngineCore`; **not** KVM x86 CPL0 |
| `HvVm` / `HvVcpu` | `carrick-hal/src/hypervisor.rs:14/28` | KVM, bhyve |
| `VcpuScheduler` | `carrick-hal/src/vcpu_sched.rs:63` | `HostCondvarScheduler` |
| `SchedulingPolicy` | `carrick-hal/src/scheduler.rs:434` | `GuestCpuPolicy` |
| `HostBackend` | `carrick-runtime/src/threaded_loop.rs:40` | HVF only (dead code elsewhere) |
| `PersistentExecutor[Factory]`, `PersistentTaskBinding`, `TaskBindingResolver` | `vcpu_loop/executor/{backend,binding}.rs` | HVF and x86 CPL0, two implementations each |
| `PersistentQuantumJob`, `ProductionHvpatchLoopPoll`, `Hvpatch{Clone,Process}BackendOps` | `continuation/quantum.rs:55`, `binding.rs:636`, `lifecycle.rs:93/240` | HVF only |
| `StoppedSlotBackend` and helpers (`run_guest`, `settle_zone_exit`, `publish_stopped_zone_slot`) | `carrick-kernel/src/dispatch/carrier_loop.rs:1108/1002/1052/1158` | HVF executor, soft A64 runner; not x86 CPL0 |
| `CarrierLifecycleMappings` | `carrick-kernel/src/dispatch/carrier_lifecycle.rs:123` | all ring carriers |
| Loops | `vcpu_loop` executor pool (HVF and CPL0); `threaded_loop` wraps it (HVF); `carrier_loop.rs` has no run loop, only `rerun_after_owner_release` (`:712`); soft A64 has its own `drive_single_process_engine` (`runner.rs:1400`) | — |

Typed contention already exists and the design reuses it rather than adding a
third form: `carrick-sched-core/src/refusal.rs` (`Attempt`, `ReleaseCause`,
`Rerun`, linear `ReleaseTicket`, sealed `ContentionSource`),
`vcpu_sched.rs:42` `Admission{Granted, Pending}`, and
`threaded.rs:471` `VcpuLeaseDrainEnrollment`. Generations and brands exist as
`ExecutionGeneration`, `ThreadExecutionLease`, `ResidencyGeneration`,
`ExactHardwareKick`, `CarrierVmGeneration`, and #3536's
`CarrierCustodyBrand` with its carrier-private `Seal`.

Backend selection: `carrick-kernel/src/page_profile.rs:20` has only
`HvfAarch64` and `KvmX86Cpl0`. `prepare.rs:2133` hard-wires
`Cpl0Carrier::boot_production`. Soft A64 is reachable only through
`carrick debug soft-run`; soft x86, KVM ARM, bhyve and NVMM are not reachable
from `prepare` at all.

### 1.9 Duplication summary

| Mechanism | Copies | Approximate duplicated production lines |
|---|---|---|
| Capability and topology construction | 5 backends, 5 count sites, 5 budget sites | ~150 plus ~35 literal sites |
| Persistent executor and task binding | 2 (HVF, x86) | ~930 HVF executor + ~1,200 x86 executor and binding against one shared role |
| Boot, peer start, worker handoff | 2 (KVM x86, soft x86) plus 3 ARM bring-ups | ~275 soft x86 against ~350 KVM; ~200 across ARM bring-ups |
| Carrier VM destroy and teardown order | HVF typed protocol, x86 and soft by drop order | ~400 |
| Fork-stock host custody | 2 (HVF, x86) | ~510 HVF against ~600 x86 |
| Exec staging and settlement | 2 (ARM inventory, x86 `exec_service`) | ~600 protocol per side (page-table work excluded) |
| Thread-birth venue | 3 (HVF task-only, x86 ring, soft A64 refusing) | ~600 task-only logic, aarch64-only |
| Kick and idle-lane | 8 trait descriptions, 2 owned-kick/idle implementations | ~350 |

## 2. Trait and type design

### 2.1 Owning crates

- **`carrick-guest-arch`** (`no_std`, compiled into EL1 and CPL0) keeps the
  guest-visible record: `CarrierCapabilities`, `ThreadExecutors`, `CpuCount`,
  `VcpuBudget`. Its layout is pinned and does not change. The guest only reads
  it; no guest stack carries a new type. Its raw constructor becomes
  `unsafe` and ratcheted, and the only safe mint is in `carrick-hal` (2.2.1).
- **`carrick-hal`** (host, `std`) owns the lifecycle trait set: `CarrierProfile`,
  `CarrierTopology`, `CarrierBackend`, `CarrierCpu`, and the generalized
  `CarrierVmLedger`/`CarrierVmHandle`. Every backend crate already depends on
  `carrick-hal`; none depends on `carrick-runtime` for production code.
- **`carrick-runtime`** keeps the single executor (`CarrierExecutor<C>`), the
  pool and the task-binding directory, generic over `C: CarrierCpu`.
- **`carrick-kernel`** and **`carrick-el1-linux`** keep the lifecycle policy
  (clone, fork, vfork, exec, exit) and consume `ThreadExecutors` and the
  profile rows. They do not learn about backends.
- **`carrick-aarch64`** and **`carrick-x86-cpl0-host`** keep only per-ISA
  register images, page-table installs and exec image building.

**Decision (reversible):** the trait set goes in `carrick-hal`, not a new
`carrick-carrier` crate. *Alternative:* a new crate gives a cleaner dependency
edge but adds a crate move to every slice. Revisit if `carrick-hal` grows a
second unrelated responsibility.

### 2.2 Profile and topology (the guest-visible contract)

```rust
// carrick-hal::carrier::profile
pub struct CarrierProfile {
    pub executors: ThreadExecutors,      // Siblings | RingScheduled | RootOnly
    pub fork: ProcessFork,               // Native | Refused        (K2 row 2)
    pub exec: ExecVenue,                 // NativeSuccessor | Refused (K2 row 3)
    pub cow: CowSupply,                  // GuestGrant | HostOnly   (K2 row 7)
    // remaining #3504 K2 rows fold in here; this struct is K2's
    // `ImplementedPolicies`, renamed, not a second list beside it.
}

// carrick-hal::carrier::topology
pub struct HostCarrierLimits {            // caps only; each can lower the result, none sets it
    image_cpu_capacity: NonZeroU8,        // from the ISA image type (below), not chosen per backend
    per_vm_vcpu_max: NonZeroU32,          // HVF: hv_vm_get_max_vcpu_count (per VM); KVM: KVM_CAP_MAX_VCPUS
}
impl HostCarrierLimits {
    pub fn new<I: CarrierImage>(per_vm_vcpu_max: NonZeroU32) -> Self; // capacity = I::CPU_CAPACITY
}
pub trait CarrierImage: sealed::Sealed { const CPU_CAPACITY: NonZeroU8; }
// Sealed in carrick-hal; implemented only there, for the two image markers
// (Cpl0Image, El1Image), from the image ABI's per-CPU section constant
// (x86: today's CPL0_CPU_COUNT, moved into the image ABI; ARM: MAX_GUEST_CPUS).
pub struct CarrierTopology { cpu_count: CpuCount, vcpu_budget: VcpuBudget } // private fields
impl CarrierTopology {
    pub fn cpu_count(&self) -> CpuCount;
    pub fn vcpu_budget(&self) -> VcpuBudget;
}
pub fn carrier_topology<B: CarrierBackend>(backend: &B) -> CarrierTopology;
/// The one publication route (2.2.1). Mints the record internally.
pub fn stamp_carrier_capabilities<B: CarrierBackend>(
    topology: &CarrierTopology, slot: &CarrierCapabilitiesSlot, counter: CounterFrequency,
) -> Result<(), CapabilityConflict>;      // executors come from B::PROFILE
```

- `carrier_topology` is the **only** place a guest CPU count is computed.
  It takes `carrick_host::host_facts::logical_cpu_count()`, which already
  applies `CARRICK_EXPOSED_CPUS`, and clamps it to one `MAX_GUEST_CPUS` and
  to the image's `CPU_CAPACITY`. The budget derives from the count and
  `per_vm_vcpu_max` by one rule. `carrick-hal` already depends on
  `carrick-host` and `carrick-guest-arch`, so no new crate edge is needed.
- The scheduling policy is built *from* the topology
  (`GuestCpuPolicy::new(topology.cpu_count())`), not the reverse. The
  kernel's `publish_guest_cpu_count`
  (`carrick-kernel/src/kernel/scheduler.rs:2699`) publishes the topology's
  count, so its one-answer-per-run check stays.
- x86's image capacity is a property of the CPL0 image, the per-CPU pages it
  compiles. Today that is `CPL0_CPU_COUNT = 2` (`carrick-x86/src/cpl0_entry.rs:19`).
  S1 renames it to the image's `CarrierImage::CPU_CAPACITY` and stops using
  it as the live count. **S1 alone does not fix #3585.** It reduces #3585 to
  one constant, which #3587 raises with the per-CPU image work it already
  proposes (its `CPL0_MAX_CPUS`, not on main).

#### 2.2.1 The constructor boundary (amendment 1)

Round 1 made `CarrierCapabilities::new` `pub(crate)` in `carrick-guest-arch`
and called it from `carrick-hal`. That does not compile.

**What Rust can and cannot express here.** Rust has no friend crates. The
record and its zone slot live below both `carrick-hal` and the backends
(`carrick-guest-arch` and `carrick-sched-core`), because the guest decodes
them. Any item `carrick-hal` can use from those crates, a backend can use
too, since every backend depends on everything `carrick-hal` depends on. A
sealed trait, an owner `Seal` or a token type defined down there cannot
admit `carrick-hal` and refuse a backend. The #3503 brand pattern stops a
foreign brand from being mixed into a carrier's registry, not anyone from
defining a brand.

Round 2's first draft moved the rule into `carrick-guest-arch`. That would
create a crate cycle (`guest-arch → carrick-host → carrick-guest-mem →
guest-arch`) and still leave the rule callable by backends. It is withdrawn.

**The boundary therefore has two layers.** Each is checked mechanically.

1. **The only safe constructor is in `carrick-hal`.**
   - `carrier_topology`, `stamp_carrier_capabilities` and the private
     `CarrierTopology::capabilities` live in `carrick-hal::carrier::topology`.
   - The record is built inside `stamp_carrier_capabilities`. It is never
     returned as a constructor result.
   - `CarrierTopology` has private fields, and `HostCarrierLimits` has
     private fields with one generic constructor, so a backend cannot
     assemble either by hand.
   - A backend calls `carrier_topology(self)` and `stamp_carrier_capabilities(..)`.
     Both take measured or compiled inputs. `CarrierImage` is sealed in
     `carrick-hal`, so the image capacity is not a backend choice. A backend
     cannot supply a count or a record. It reports one value,
     `per_vm_vcpu_max`. That is a host measurement which only bounds the
     vCPU *budget*, never the CPU count.
2. **The lower primitive is `unsafe` and ratcheted.**
   - In `carrick-guest-arch`, the record's safe four-fact `new` is removed.
     It is replaced by `pub unsafe fn from_parts_unchecked(..)`, whose
     contract reads: "only the carrier topology mint and the zone-slot
     codec".
   - The slot's raw `publish(CarrierCapabilities)` and
     `encode_carrier_capabilities_slot` (`carrick-sched-core/src/lib.rs:2264–2340`,
     `:3367–3400`) become `unsafe` the same way.
   - A new authority-debt family, `CarrierCapabilityMint`, counts every call
     of these three items. **This is new tooling.** `Family` is a closed
     enum (`carrick-xtask/src/authority_debt.rs:16–39`), and no existing
     scanner counts calls of an arbitrary function. S1 therefore adds a
     `Family` variant and a call scanner in the authority-source pass, and
     records its known-answer run.
   - Counters are keyed by owning item path; test code is already excluded.
     Per AGENTS.md, a backend call can then land only through a recorded
     cohort admission, which states its reason and links a retiring issue.
     Ceilings:

     | Crate | Ceiling |
     |---|---|
     | `carrick-hal::carrier::topology` | 3 |
     | the `carrick-sched-core` slot codec (decode in `read()`) | 1 |
     | everything else | 0 |

     A backend call fails the gate, as any authority rise does.
   - The seven call sites of today's `new` (HVF `hvf_aarch64_engine.rs:519`,
     KVM ARM `kvm_aarch64_engine.rs:72`, KVM x86 `cpl0_boot.rs:1266`, soft x86
     `carrier.rs:411`, soft A64 `facade.rs:106`, the decode at
     `carrick-sched-core/src/lib.rs:2334`, and the
     `carrick-kernel/src/dispatch/carrier_lifecycle.rs:379` test) and the
     `encode_carrier_capabilities_slot` caller (`facade.rs:127`) all move to
     the HAL route.
   - `carrick-sched-core/src/tests.rs:4782` cannot use a `carrick-hal`
     fixture: `carrick-hal` depends on `carrick-sched-core`, so the types
     would not match. It calls the `unsafe` constructor directly under
     `cfg(test)`, which the ratchet already excludes.

Pinned by compile-fail doctests:

| Attempt | Error |
|---|---|
| record literal `CarrierCapabilities { .. }` | E0451 |
| `CarrierCapabilities::new` | E0599 |
| a safe call of `from_parts_unchecked` | E0133 |
| `CarrierTopology { .. }` | E0451 |
| `HostCarrierLimits { .. }` | E0451 |

The layout rows (`CARRIER_CAPABILITIES_LAYOUT_FACTS`) become pinned literals
for size, alignment and every field offset on both image ABIs, instead of
values derived from the type (rule 14c). The guest ABI and the layout do not
change, and no mechanism changes crate.

*Alternatives considered:*
- A process-once linear token that HAL claims first. Soundness then depends
  on who calls first.
- Moving the slot up into `carrick-hal`. That is impossible: the guest reads
  the slot, and `carrick-hal` is `std`.

The ratchet is the existing tool for exactly this kind of authority.

- `GuestVmBackend::{vcpu_budget, wait_for_vcpu_slot, reclaims}`, the
  `ThreadedEngine` copies, `Cpl0BootCarrier::cpu_count`, `CPL0_CPU_COUNT` as
  a count, and the literal `2`s all read `CarrierTopology` instead, then are
  deleted. `MAX_GUEST_CPUS` keeps one definition, `carrick-hal/src/scheduler.rs:21`;
  `carrick-core/src/affinity.rs:7` re-exports it, or moves to
  `carrick-guest-arch` if `carrick-core` cannot depend on `carrick-hal`.

### 2.3 The backend and its CPU

```rust
// carrick-hal::carrier
pub trait CarrierBackend: Sized + 'static {
    const PROFILE: CarrierProfile;
    type Seal;                                   // carrier-private (#3503)
    type Vm: CarrierVmHandle<Brand = Self>;
    type Cpu: CarrierCpu;
    type Boot;                                   // ISA boot plan (image, frames)

    fn limits(&self) -> HostCarrierLimits;
    fn shared_budget(&self) -> Option<SharedHostBudget>;   // 2.8; HVF only today
    /// Raw create under a ledger `Creating` generation. Host contention
    /// (HV_NO_RESOURCES, a full permit table) is `HostAttempt::Contended`
    /// with a ticket from a named release source (2.8), never an error and
    /// never a timed retry.
    fn create_vm(&self, seal: &Self::Seal, generation: CarrierVmGeneration,
                 topology: &CarrierTopology) -> HostAttempt<Self::Vm>;
    /// Called on the worker thread that will run the CPU (HVF needs this).
    fn create_cpu(&self, vm: &LiveVm<'_, Self>, slot: CpuSlot) -> HostAttempt<Self::Cpu>;
    fn install_boot(&self, vm: &LiveVm<'_, Self>, boot: &Self::Boot)
        -> Result<BootFrames<Self::Cpu>, CarrierError>;
}

pub trait CarrierCpu {                           // today's CarrierCpuBackend (carrier_cpu.rs:97), moved
    type Image;                                  // ISA register image (boxed, never by value on EL1/CPL0 stacks)
    type Kick: VcpuKickDyn + Clone + Send + Sync + 'static;   // = CarrierCpuBackend::KickHandle
    fn for_current_thread_kick() -> Self::Kick;  // kept as is
    fn load(&mut self, image: &Self::Image) -> Result<(), CarrierError>;
    fn save(&mut self, into: &mut Self::Image) -> Result<(), CarrierError>;
    /// Kept from x86 (carrier_cpu.rs:106–108): arm `kick` for the next guest
    /// entry, idle or loaded, so a kick sent between the caller's final
    /// reschedule check and entry is not lost.
    fn arm_run_kick(&mut self, kick: &Self::Kick) -> Result<(), CarrierError>;
    /// Kept from x86: infallible, no CPU borrow, so every exit path can call it.
    fn disarm_run_kick(kick: &Self::Kick);
    /// Guest entry. Callable only with a live `ArmedKick` for this CPU slot;
    /// `ArmedKick` has no public constructor (only `ArmedKick::arm`).
    fn run(&mut self, armed: &ArmedKick<Self>) -> Result<CpuExit, CarrierError>;
    fn complete_pending_io(&mut self) -> Result<(), CarrierError>;
    fn physical_slot(&self) -> CpuSlot;
    fn reset_for_shutdown(&mut self) -> Result<(), CarrierError>;
}
```

#### 2.3.1 The kick handoff (amendment 3)

Round 1 replaced x86's `arm_run_kick` and `disarm_run_kick` with an
undefined `ArmedKick` argument. Both operations are kept as they are. The
protocol below is today's x86 executor order (`executor/cpl0.rs:1440–1478`),
named and made structural.

**Owner.** The single `CarrierExecutor` arms and disarms, once per guest
entry, on the thread that owns the CPU. No backend and no kicker arms or
disarms on its behalf. A backend implements only what "armed" means for its
hardware.

**Kicker side** (any thread: scheduler, signal pump, page-table drain).
1. Publish the reason first: need-resched, pending host work for the slot, or
   a pending signal. This is a store with `Release` ordering.
2. Then deliver through the handle: `ExactHardwareKick`, then
   `VcpuKickDyn::kick`.

The kicker never needs to know whether the CPU is armed.

**Executor side, per entry:**

```rust
// ArmedKick owns a clone of the kick handle and the (slot, task) it armed;
// it borrows nothing from the executor, so the checks below may take &mut self.
let armed = ArmedKick::arm(self.physical.cpu_mut(), self.idle_kick.clone(), task)?;
                                                  // = arm_run_kick, then a SeqCst fence
if let Some(why) = self.final_checks(task, need_resched, host_signal) {
    drop(armed);                                  // Drop = C::disarm_run_kick(&kick)
    return why;
}
let exit = self.physical.cpu_mut().run(&armed);   // C::run checks armed.slot == its slot
drop(armed);                                      // disarm after the guest has been left
```

- **The token.** `ArmedKick<C>` is linear.
  - It has no `Clone` and private fields. Its only source is `ArmedKick::arm`,
    which calls `C::arm_run_kick`.
  - It owns a clone of `C::Kick`, plus the armed `CpuSlot` and task
    generation. It holds no borrow of the CPU or the executor. That is what
    lets the final checks, which today take `&self` and `&mut self`
    (`cpl0.rs:1229`, `:768`), run while it is alive.
  - x86's `disarm_run_kick(kick)` already takes no `self` for exactly this
    reason.
  - `CarrierCpu::run` takes `&ArmedKick<Self>`, so an unarmed entry does not
    type-check. A literal token is `compile_fail,E0451`.
  - `run` refuses a token armed for another slot or task with a typed
    invariant. This is how `arm_loaded_kick` binds the task today
    (`carrier_cpu.rs:484–495`).
- **Disarm.** The token's `Drop` calls `C::disarm_run_kick`. That covers
  every way out: a skipped entry, an error, or a panic. `run` returns only
  after the backend has left the guest, and then the token disarms. No executor path can forget to
  disarm. Today that takes five hand-written calls (`cpl0.rs:1447/1463/1470/1475/1928`).
- **Ordering.** The executor stores "armed", fences, then loads the published
  reasons. The kicker stores its reason, fences, then kicks. For any kick,
  one of these holds:
  - the executor's final checks see the reason and skip entry; or
  - the kick lands on an armed CPU, so the next or current `run` exits
    promptly.

  The reason is never lost between the check and entry.
- **What "armed" must mean in each backend.** A kick delivered after
  `arm_run_kick` returns makes the next `run` return to the host before any
  guest (EL0 / CPL3) instruction retires, or makes the current one exit.

  | Backend | Mechanism | Status |
  |---|---|---|
  | KVM | `run_map().arm_kick` (`carrick-vmm-kvm/src/carrier_cpu.rs:89`): the kick sets `immediate_exit` and signals | today |
  | soft x86 | the `ApicNode` binding (`carrick-vmm-soft/src/backend.rs:310`) | today |
  | soft A64 | the seat's stop word, read by the block runner at entry | new in S3b |
  | HVF | arm publishes the slot's vCPU id (`bind_zone_slot_vcpu`, `carrick-vmm-hvf/src/vcpu_kick.rs:186`), so `hv_vcpus_exit` can reach it | in S3c |

  HVF has one open host fact: whether an `hv_vcpus_exit` sent to a vCPU
  that is armed but not yet inside `hv_vcpu_run` makes the next run return
  at once. Today the code assumes it doesn't matter: "the worst case is a
  missed kick the next syscall boundary catches" (`carrick-vmm-hvf/src/vcpu_kick.rs:174–176`).
  Under this contract that is a lost kick.
  - S3c qualifies the fact first with a standalone HVF probe, as
    `owed_kick.rs` did for GIC pending state.
  - If the exit is not sticky, HVF's arm also raises the redistributor-pending
    kick SGI (`owed_kick.rs` mechanism). That state survives across run
    returns. The SGI is taken in Carrick's EL1 vector, which surfaces the
    kick before any guest EL0 instruction.
  - If neither meets the contract, S3c is blocked. The note does not weaken
    the contract for HVF.
- **Witness**, red-first through the production executor on each backend:
  a pause point after `arm` and before `run`, in the
  `kvm-pool-test-control` style that exists today (`cpl0.rs:1440`). It
  changes no path; it holds the executor there. While it is held, a second
  thread sends a real kick through the production kick API. The entry must
  return `Kick` before any guest EL0/CPL3 instruction retires (the guest's
  progress marker is unchanged). The mutant
  removes the arm or moves it after the final checks, and the witness must
  then hang to its bound.

`ArmedKick` replaces the eight descriptions of a kick in 1.6 only at the
entry edge. `VcpuKick`, `ExecutorKick`, `VcpuRegistry` and
`ExactHardwareKick` keep their roles on the kicker side.

`LiveVm<'g, B>` is a borrow of the ledger's `Live` generation, branded with an
invariant lifetime as in #3536 round 3, so a CPU cannot be created against a
destroyed or successor VM. `CpuSlot` is a typed index below
`topology.cpu_count`, issued by the topology, never a bare `usize`.

What each backend implements:

| Backend | `CarrierBackend` | `CarrierCpu` | `PROFILE.executors` |
|---|---|---|---|
| HVF | `hv_vm_create`, GIC, permit table, stage-2 records | `hv_vcpu_run`, `hv_vcpus_exit`, register image | `RingScheduled` (what it really does, see 1.2) |
| KVM x86 CPL0 | `KVM_CREATE_VM`, irqchip, LAPIC routes | `KVM_RUN`, `immediate_exit`, MSI re-entry | `RingScheduled` |
| soft A64 | soft stage 2, seat arbiter | block runner seat | `RootOnly` until slice S3b, then `RingScheduled` |
| soft x86 | `SoftMachine` set | `SoftMachine::step_with_kick`, `ApicNode` | `RingScheduled` |
| KVM ARM, bhyve, NVMM | seam: implement when they reach `prepare` | — | — |

### 2.4 Executor, binding and the loop

- `PersistentExecutor` keeps its 22-method contract and gains **one**
  implementation, `CarrierExecutor<C: CarrierCpu, B: IsaTaskBinding>`. The ISA
  binding supplies `load_identity`, image capture and exec retarget; the
  executor supplies residency, settlement, idle lanes and kick arming once.
- `PersistentTaskBinding` gets one directory type; the per-ISA part shrinks to
  an `IsaTaskBinding` with the register and MM-root identity checks.
- The x86 executor joins the kernel's `carrier_loop` helpers
  (`settle_zone_exit`, `publish_stopped_zone_slot`, `StoppedSlotBackend`),
  which HVF and soft A64 already use.
- `HvpatchQuantumJob`/`ProductionHvpatchLoopPoll` lose the `Hvpatch` name and
  become the one quantum job. `HostBackend` folds into `CarrierBackend`'s host
  services (futex, pump, timer) and is deleted.

### 2.5 Custody, fork, vfork, exec and teardown

- **Carrier VM ledger.** `CarrierVmLedger<B>` and `CarrierVmHandle` move from
  `carrick-aarch64::carrier_custody` to `carrick-hal::carrier::custody` with an
  associated `type Records` (HVF: the stage-2 record table; x86 and soft x86:
  an empty record type). The destroy protocol (`destroy_vm_with_custody`,
  `commit_destroy`, parked released custody) is then the only teardown order
  for every backend. x86's `Drop for Cpl0HostCustody` becomes that commit.
  The generalized state machine is 2.5.1. It is #3536 round 5's, not a
  second design.
- **Fork stock.** One `HostForkStock` trait over `carrick_hal::fork_stock`
  records; HVF `fork_stock.rs` and x86 `cpl0_anonymous` fork-stock service
  become its two implementors, then one, as the page-install step moves into
  the ISA layer.
- **Fork and vfork policy** stay where they are (`carrick-el1-linux`,
  `carrick-kernel`). The carrier answers only `PROFILE.fork`. The old
  host-`fork` paths (`X86Vmm::rebuild_child_after_fork_vfork`,
  `ThreadedEngine::materialize_process` on x86) are retired with the engine
  lane.
- **Exec.** One staging protocol (prepare, stage, settle, release at carrier
  exit) behind `PROFILE.exec`; the ISA supplies `ExecImageInstall` (page tables
  and frames). HVF's old "mature VMM" rebuild branch is deleted, so carrier
  exit is the only VM destroy.

#### 2.5.1 The generalized ledger, matching #3536 round 5

The director's round-5 ruling on #3536 (2026-12-04) fixes the shape. S5
moves it to `carrick-hal` unchanged, with `type Records` added. #3536 is
still open (head `3f21075d74`), and round 5 is being written by its own
lane. S5 does not start until it lands, and the names below follow whatever
round 5 picks.

Today's #3536 sequence is:

1. `begin_destroy`: `Live` → `Destroying` (`carrier_custody.rs:671`).
2. The raw destroy (`hv_vm_destroy`).
3. If the raw destroy fails, `abort_destroy`: `Destroying` → `Live`
   (`:692`).
4. If it succeeds, the custody release and the physical proof
   (`commit_destroy`). Success reaches `Vacant`. A refused proof parks the
   released custody.

The ruling adds an owner to the in-flight release and keeps three distinct
`Destroying` phases:

```rust
pub enum CarrierVmLifecycle<B: CarrierBackend> {
    Vacant,
    Creating(CarrierVmGeneration),
    Live(CarrierVmGeneration),
    Destroying { generation: CarrierVmGeneration, phase: DestroyPhase<B> },
}
pub enum DestroyPhase<B: CarrierBackend> {
    /// Begun; the raw destroy is in flight and nothing is released yet.
    /// `owner` may abort (back to Live) or proceed to Releasing.
    Unreleased { owner: DestroyOwner<B> },
    /// Custody release and physical proof in flight. Only `owner` may commit.
    Releasing { owner: DestroyOwner<B> },
    /// The proof was refused; the released custody waits here intact. No owner.
    Parked { released: B::Released },
}
```

`DestroyOwner<B>` is linear and branded with #3536's invariant `'id`. It has
no `Clone`, and only the ledger mints it.

| From | Operation | To | Who | Release edge fires? |
|---|---|---|---|---|
| `Live(g)` | `begin_destroy` mints an owner | `Unreleased{owner}` | the first destroy-entry caller | no |
| `Unreleased{owner}` | the raw destroy fails: `abort_destroy(owner)` | `Live(g)` | owner only | **yes** |
| `Unreleased{owner}` | the raw destroy succeeds: `release_destroyed(owner)` | `Releasing{owner}` | owner only | no (still owned) |
| `Releasing{owner}` | `commit_destroy(owner)`; the proof succeeds | `Vacant` | owner only | **yes** |
| `Releasing{owner}` | `commit_destroy(owner)`; the proof is refused | `Parked{released}` | owner only | **yes** |
| `Parked{released}` | the destroy entry takes the custody under the lifecycle lock and mints an owner | `Releasing{owner'}` | any destroy-entry caller | no |
| `Unreleased` or `Releasing` | a second destroy entry | unchanged; the caller gets `HostAttempt::Contended(ticket)` | — | — |
| any owned phase | an operation with a non-matching owner | unchanged; refused, with the argument handed back untouched | — | — |
| `Creating(g)` | destroy entry | `NoLiveGeneration`, as today | — | — |

- **Every way out of an owned phase is a row, including failures.**
  - `release_destroyed` can fail after the raw destroy succeeded
    (`carrier_custody.rs:1291`). Going back to `Live` would be wrong, and
    nothing is parked yet. That failure moves the ledger to a terminal
    `Quarantined(g)` and fires the edge. A woken waiter's rerun sees
    `Quarantined` and returns the ledger's typed invariant, a broken
    invariant under AGENTS.md (fatal for the carrier), never a wait.
  - A `DestroyOwner` dropped without being consumed (an error path, or a
    panic) does the same in its `Drop`: `Quarantined`, then the edge.
  - So no owned phase can end without firing the edge.
- **The edge fires on every transition out of an owned phase** that a
  waiter could act on: back to `Live` (the waiter reruns and begins its
  own destroy), `Vacant` (done) or `Parked` (the waiter takes over the
  retry). `Unreleased → Releasing` keeps the same owner, so a waiter
  would only park again; it does not fire. No owned phase can be left
  without firing the edge.
- **The phases are distinct variants.** A second commit cannot run
  `release_destroyed` twice, and `park` never replaces a value. Both #3536
  round-4 P0s therefore have no representation.
- **`DestroyInFlight` is "not now".** The release edge belongs to the
  ledger. It is the in-process instance of 2.8's `HostReleaseSource`: an
  epoch word that the ledger bumps in the three "yes" rows above, under the
  lifecycle lock.
  - The second caller is carrier exit (`trap.rs:1085`) or the exec rebuild
    (`trap/execve_rebuild.rs:2025`).
  - It keeps its owned operation, the exact generation, and holds no ledger
    lock.
  - It snapshots the epoch, probes the lifecycle once, parks on the epoch,
    then reruns the same destroy entry.
  - It is never a `TrapError`.
- **Witness**, "Busy once, then success", through the production destroy
  entry. #3536 round 5 witnesses it on HVF.
  - S5 adds the same witness on KVM x86 and soft x86 carrier exit, which
    only then use the ledger. A feature-gated pause point holds the first
    owner inside `commit_destroy`; it changes no path. A second production
    destroy entry runs meanwhile. It parks, and after the first commit it
    reruns to `Vacant`.
  - A second witness pauses in `Unreleased` and fails the raw destroy. The
    waiter must rerun from `Live`.
  - Mutants: (a) `Contended` mapped to `TrapError`; (b) no edge on
    `abort_destroy`. (a) must fail. (b) must hang to the test's bound.
- **Drop** forgets the parked custody first, then fires the fixed
  `carrier-custody-leak` USDT probe. There is no trait hook, so no panic can
  unwind through a live `Released` (round 5, item 3).

### 2.6 Typed states summary

| State | Type | Source |
|---|---|---|
| VM generation | `CarrierVmGeneration` | exists, `carrick-core-abi` |
| Live VM borrow | `LiveVm<'g, B>`, invariant `'g` | new, #3536 pattern |
| Custody brand | `CarrierCustodyBrand::Seal` (carrier-private) | exists in #3536, moved |
| CPU slot | `CpuSlot` (below `CpuCount`) | new |
| Guest-zone contention | `Attempt`/`Rerun`/`ReleaseTicket` | exists, `carrick-sched-core/src/refusal.rs` |
| Host carrier contention | `HostAttempt`/`HostReleaseTicket` over `HostReleaseSource`; reuses `Rerun` and `InvariantKind` | new, 2.8 (guest `ReleaseTicket` is bound to a zone object queue) |
| Destroy ownership | `DestroyPhase::{Unreleased{owner}, Releasing{owner}, Parked}`, linear `DestroyOwner` | #3536 round 5, moved in S5 |
| Guest entry | linear `ArmedKick` | new, 2.3.1 |
| Executor admission | `Admission{Granted, Pending}` | exists, `vcpu_sched.rs:42` |
| Execution authority | `ThreadExecutionLease`, `ExecutionGeneration`, `ResidencyGeneration`, `ExactHardwareKick` | exist |
| What the carrier can do | `CarrierProfile` (K2 `ImplementedPolicies`) | #3504, renamed |

No new contention, generation or brand type is invented where one exists.
Two new types do appear, and neither duplicates an existing one:
- the host ticket. The guest `ReleaseTicket` cannot be minted without a
  zone `ObjectNotificationTicket` (`refusal.rs:81–86`), and carrier creation
  runs before any zone exists.
- the `ArmedKick` entry token.

### 2.7 Fold-in table

| Existing | Fate |
|---|---|
| `CarrierCpuBackend` (x86-cpl0-host) | moves to `carrick-hal` as `CarrierCpu` |
| `Cpl0BootCarrier`, `ProductionMemberCpu` | fold into `CarrierBackend` and the neutral boot sequence |
| `Aarch64PersistentCarrier` | hardware methods → HVF's `CarrierCpu` impl; task-engine attach/detach → ARM `IsaTaskBinding`; trait deleted |
| `Aarch64ExecutorFactory`, `PersistentExecutorFactory` | one factory |
| `HvpatchPersistentExecutor`, `Cpl0PersistentExecutor` | one `CarrierExecutor` |
| `GuestVmBackend` | memory accessors stay; budget, slot wait, reclaim and fork-RAM strategy → topology and profile; `process_exit_cleanup` → ledger commit |
| `ThreadedEngine` M:N slot and fork methods | retired with the engine lanes (S8) |
| `HvVm`/`HvVcpu` | KVM and bhyve implement `CarrierBackend`/`CarrierCpu` instead |
| `HostBackend` | folded, deleted |
| `CarrierVmLedger`/`CarrierVmHandle` (#3536) | moved to `carrick-hal`, generalized |
| `VcpuKick`, `ExecutorKick`, `VcpuRegistry` | kept: they are the kick type and the scheduler side |
| `StoppedSlotBackend` and `carrier_loop` helpers | kept; x86 joins |
| HVF `create_with_no_resources_backpressure[_bounded]`, `HostRetryClock`, `vcpu_gate::park_for_slot`, `admission_retry::retry_with_clock` | deleted in S3c; replaced by 2.8 |

### 2.8 Host contention and its wake edge (amendment 2)

Round 1 said that `create_vm`/`create_cpu` would return
`carrick-sched-core`'s `Attempt::Contended`. That cannot work. `Attempt`
carries only a `ReleaseCause` (`refusal.rs:46–55`). Its ticket is minted
from a guest-zone object queue, and carrier creation runs before the zone
exists. Today HVF holds the vCPU permit across a timed retry
(`vcpu_admission.rs:928–930`): 25 ms parks inside a 10 s budget
(`:823–849`). The 25 ms park is the only cross-process wake, because "that
process's notify can't reach this process's condvar". The contract below
replaces it.

**Where waiting happens.** HVF refuses vCPU creation after the first run
(`CreateAfterFirstRun`, `trap/vcpu_topology.rs:49`). So every
`create_vm`/`create_cpu` runs at carrier boot, or at a carrier rebuild, on a
host thread that holds no guest execution capacity, no ring lease and no
zone lock. Parking that thread blocks no guest task and needs no
continuation.

**Types** (`carrick-hal::carrier::admission`):

```rust
pub enum HostAttempt<T> {
    Ready(T),
    Contended(HostReleaseTicket),          // linear: #[must_use], no Clone, Drop asserts discharged
    Refused(InvariantKind),                // reused from refusal.rs; a named host verdict, never an errno
}
pub trait HostReleaseSource: sealed::Sealed {   // implementors live in carrick-hal only
    /// Snapshot the release epoch; the only ticket constructor.
    fn observe(&self) -> HostReleaseTicket;
    /// Block until the epoch differs from the snapshot (at once if it already
    /// does), discharging the ticket. No timeout.
    fn park(&self, ticket: HostReleaseTicket) -> Rerun<()>;
}
```

#### 2.8.1 Two resources, two sources

Today's code mixes two resources. Each gets its own release source:

| Resource | Contended when | Table (`carrick-kernel-arena/src/arena.rs`) | Epoch bumped by |
|---|---|---|---|
| Carrick's admission budget (soft ceiling 120, `vcpu_admission.rs:60`) | the permit table is full | `permits` (`:52`) | any permit free, registered or not |
| Hypervisor.framework VM capacity (about 127 VMs machine-wide, `vcpu_admission.rs:40–50`) | `hv_vm_create`/`hv_vcpu_create` returns `HV_NO_RESOURCES` | `vm_slots` (`:61`) | only a free that really returned capacity: a completed `hv_vm_destroy`, or a holder process's observed exit |

The split removes the busy loop that a single epoch would cause. A waiter
returns its own probe's permit, and that bumps only the permit epoch.
Nobody waiting on Hypervisor.framework capacity is woken by it.

**`vm_slots` must be a true residency ledger.** It is not one today.
`process_exit_cleanup` calls `cooperative_release_atomic_permit()`
(`hvf_aarch64_engine.rs:1402`, `vcpu_admission.rs:802–807`), which frees the
process's `vm_slots` entries *before* exit. Meanwhile the `ManuallyDrop` VM
still holds Hypervisor.framework capacity, and the arena notes that permits
under-report residency (`arena.rs:54–60`). The design changes this:

- **Cooperative release at exit** frees only permits. It marks the
  process's `vm_slots` entries `Exiting`, with the owner identity kept. It
  does not free them.
- **A `vm_slots` entry is freed in exactly two places, each followed by an
  epoch bump:**
  1. after `hv_vm_destroy` returns (carrier exit; the ledger commit, 2.5.1);
  2. after the owner's exit is observed (below).

  Both go through the generation-guarded `free_exact`
  (`vcpu_admission.rs:539`).
- **Epoch and wake.** Each table header gains a `release_epoch: AtomicU32`.
  A bump is a `Release` increment followed by
  `carrick_host::shared_word::wake(&release_epoch, all)`
  (`carrick-host/src/shared_word.rs:77`). That is the existing
  host-neutral cross-process rendezvous for a `MAP_SHARED` word: Darwin
  `os_sync_*_SHARED`, Linux non-private `futex`, FreeBSD `_umtx_op`. SysV
  queues already use it.
- `park` is `shared_word::wait(&release_epoch, snapshot, 0)`, with no
  timeout. `PERMIT_VERSION` is bumped. This changes the arena layout, not
  the guest ABI.

**Observing holder exit, without pid reuse.**

- Each slot gets a parallel `owner_start: AtomicU64` in the table. It holds
  the owner's process start identity: `proc_pidinfo` start time on Darwin,
  `/proc/<pid>/stat` start time on Linux. The owner writes it before
  publishing the slot.
- `carrick-host::host_proc` gains one neutral operation, `watch_exit(pid,
  start) -> ExitWatch`, implemented *register, then verify*:
  - **Darwin and FreeBSD:** register `EVFILT_PROC`/`NOTE_EXIT`, as
    `dispatch/sysv.rs:6549` already does. Then compare the live start
    identity. A mismatch or `ESRCH` means the owner is already gone.
  - **Linux:** `pidfd_open`, then verify the start identity. The pidfd pins
    the process, so the check is race-free.
- A parked waiter runs one scoped watcher thread. It waits on the exit
  watches of the distinct owners recorded in `observe`, and it is joined when
  `park` returns.
- When an owner exits, the watcher frees that owner's `Exiting` or live
  slots through `free_exact` and bumps the epoch. That wakes the waiter.
- An owner already gone at watch time is reclaimed inline, before the park.

A dead owner can therefore never hold capacity unseen, and a reused pid
cannot hide one.

**An unqualified host fact.** Freeing the slot on the observed exit
assumes Hypervisor.framework has already returned that process's VM
capacity when `NOTE_EXIT` or the pidfd fires. If the release comes later,
the reprobe gets `HV_NO_RESOURCES` with nothing left to bump the epoch.
That is a lost wake, or a wrong `HOST_CAPACITY_FOREIGN` verdict.
- S3c qualifies the fact first with a standalone HVF probe: fill to
  capacity, SIGKILL one holder, then call `hv_vm_create` immediately on
  `NOTE_EXIT`.
- If the release is late, S3c is blocked until a later host edge is found.
  The note does not paper over it with a retry.

#### 2.8.2 The operation

This is the AGENTS.md contention rule, made concrete for
`HV_NO_RESOURCES`. The permit-full case is the same with the `permits` source.

1. **Keep the owned operation:** the ledger's `Creating(g)` and the
   `CpuSlot`.
2. **Release your leases.** Free this attempt's unregistered permit. That
   bumps only the permit epoch. While parked, a waiter therefore pins no
   table slot, and waiters cannot wait on one another.
3. **Enrol:** `ticket = vm_source.observe()` snapshots the `vm_slots` epoch
   and the live owners. It is taken after step 2 and before step 4.
4. **Probe once:** reclaim dead owners (above), acquire a permit, run one
   `hv_vm_create`/`hv_vcpu_create`.
   - `Ok` → `Ready`; cancel the ticket as `OperationCompleted`.
   - Another error → `Refused`, as today.
5. **`HV_NO_RESOURCES`:** free the permit again (permit epoch only), then
   classify.
   - If `vm_slots` shows **no live Carrick owner other than this process**,
     Carrick holds none of the capacity. No Carrick release can ever come,
     so the result is
     `Refused(InvariantKind { domain: "carrier-admission", code: HOST_CAPACITY_FOREIGN })`,
     before any guest instruction, with a USDT count.
   - Otherwise `Contended(ticket)`. The caller parks, then reruns from step 3.

   A release between step 3 and the park has already moved the epoch, so
   `park` returns at once and no wake is lost.

There is no deadline, no sleep and no retry budget. Every wake is a real
release, so there is no polling.

The wait ends only when a Carrick owner destroys its VM or exits. **That
is not guaranteed.**
- A long-lived owner, such as a daemon, holds the capacity for as long as
  it lives. Waiting is then the correct "not now", but it can be long.
- Runs joined by a host pipe can form a cross-run wait cycle: the holder
  blocks on output from the parked run. That is a true deadlock. Today it
  ends with the 10 s failure.

The parked run publishes a USDT `carrier-admission-parked` event with
the owner set, so `carrick trace` can name the holder. Whether a
cross-run cycle needs a typed verdict is escalated to the director
together with the foreign case.

**The foreign verdict is run-visible, so it is escalated to the director.**
Today such a run waits up to 10 s, then fails. *Alternative:* park without
classifying. That hangs whenever only foreign holders remain.

**Other backends.** KVM, the soft CPUs, bhyve and NVMM have no
cross-process hypervisor budget. KVM's per-VM vCPU maximum is a static cap,
`per_vm_vcpu_max`. `CarrierBackend::shared_budget()` returns `None` for them,
and their `create_*` never return `Contended`. The tables, `free_exact`,
the epochs, `watch_exit` and the operation all move from `vcpu_admission.rs`
(macOS-only today) into `carrick-hal::carrier::admission`.
`carrick-host::host_proc` holds the per-OS exit watch. Only HVF reports
`Some`.

#### 2.8.3 Witnesses, and the limit stated plainly

- **Production entry (HVF only).** This runs on carrick-m4, through the
  director's pass until HVF CI returns.
  - Real carrick processes fill Hypervisor.framework to `HV_NO_RESOURCES`,
    as the 127-VM residency evidence did.
  - A further carrick run then parks: it shows one `Contended` and no
    25 ms retries in `carrick trace`.
  - One holder then exits normally, and in a second run one is SIGKILLed.
    Each time the parked run boots.
  - Mutants: (a) take the snapshot after the probe; (b) free `vm_slots` at
    cooperative release. Both must leave the run parked to the test's bound.
- **Component (hosted Linux).** Two live processes run the neutral
  admission operation against an arena on Linux (futex and pidfd). The
  holder process frees the slot, and in another case is SIGKILLed. The
  parked process must rerun exactly once per real release.
  - This witness uses a probe closure in place of `hv_vm_create`. It is a
    component witness of the neutral operation, **not** a production-entry
    claim. It is not counted as evidence for HVF.
- **The limit.** `HV_NO_RESOURCES` exists only on HVF, so the
  production-entry witness exists only on HVF. That is a backend mechanic,
  not a missing witness for a neutral claim.

## 3. Migration order

Each slice deletes a duplicate, is red-first on the production entry point,
and states which backends it reaches. Sizes are coherent landables, not line
caps.

| Slice | Content | Deletes | Early consumer |
|---|---|---|---|
| **S1 Topology** | `CarrierProfile`; `carrier_topology` and `stamp_carrier_capabilities` in `carrick-hal`, the only safe mint; the record constructor `unsafe` plus a `CarrierCapabilityMint` authority-debt family (2.2.1); `CarrierImage::CPU_CAPACITY`; one `MAX_GUEST_CPUS`; pinned literal layout rows | 3 clamps, 7 `CarrierCapabilities::new` sites, `CPL0_CPU_COUNT` as a count, ~25 literal `2`s, 2 capability publication routes | **#3585** (rebase #3587 onto it: its `host_guest_cpu_count` is `carrier_topology`) |
| **S2 Thread admission** | ring thread service keys on `ThreadExecutors`: `serves_threads()` is true only when the carrier is not `RootOnly` (`thread_ledger.rs:73`, `carrier_lifecycle.rs:206`, `vcpu_loop/thread_adoption.rs:471`, `personality-linux/src/lifecycle.rs:1119/1784`) | the environment-only hatch as the deciding input | **#3352** (counted refusal instead of a hang) |
| **S3a CPU trait** | move `CarrierCpuBackend` → `carrick_hal::CarrierCpu`; KVM and soft x86 move over | x86-local trait | — |
| **S3b One executor, soft A64 first** | `CarrierExecutor<C>` is today's `Cpl0PersistentExecutor` generalized, with `ArmedKick` (2.3.1) and one task-binding directory. The ARM `IsaTaskBinding` moves out of `HvpatchTaskBinding` (`carrick-runtime`, already neutral). Soft A64 implements `CarrierCpu` over its seats, runs in the pool and publishes `RingScheduled`. The kick-between-arm-and-entry witness runs on KVM, soft x86 and soft A64. | `Cpl0PersistentExecutor` as a separate type, `run_single_process`, `SOFT_CARRIER_ACTIVE`, the five hand-written disarms | **#3352** (threads run) |
| **S3c HVF onto the executor, tests ported** | HVF implements `CarrierCpu` and the 2.8 admission. `HvpatchPersistentExecutor` logic moves into `CarrierExecutor` or the ARM binding. **In the same PR, every HVF test that covers moved logic is moved or ported to soft A64** (or the soft x86 carrier where it is ISA-neutral) and runs in hosted CI. The PR lists the moved tests and the tests kept in HVF (hv_* calls, register frames, trap entry only), with reasons. It also adds the HVF sticky-exit probe (2.3.1). | `HvpatchPersistentExecutor` (~930), `Aarch64PersistentCarrier`, the second binding, HVF's timed `HV_NO_RESOURCES` retry | #3589 only if its diagnosis puts the refusal here (4.3) |
| **S4 Boot sequence** | neutral boot, peer start and worker handoff over `CarrierBackend`; `ExecutionBackend` gains soft variants chosen in `prepare` | soft x86 `boot`/`start_initial_peer`/`into_worker_parts` (~275, with their drift) | **#1486** soft x86 L4/L5 |
| **S5 Ledger** | #3536's ledger, after its round 5 lands (2.5.1), moved to `carrick-hal` with `type Records`. x86 and soft teardown go through `commit_destroy`. | drop-order teardown, `Cpl0HostCustody` `Drop` protocol | #3589 only if diagnosed here |
| **S6 Fork stock, soft A64 fork venue** (after S3b, before S3c) | `HostForkStock`; soft A64 gains a fork/vfork venue in the shared executor. HVF's fork-stock custody moves into it, and **its HVF tests are ported to soft A64 in the same PR** | one of two host custodies; the soft runner's fail-closed fork outcome (`runner.rs:1911–1916`) | #3589 only if diagnosed here |
| **S7 Exec** | one staging protocol; HVF's VM-rebuild exec branch deleted | ~600 protocol lines on one side | soft A64 exec |
| **S8 Retire engine lanes** | KVM x86 `X86EngineCore` lane, `ThreadedEngine` M:N and host-fork methods; bhyve, NVMM and KVM ARM as `seam`s on the new traits | the older x86 lane | — |

S1 and S2 are independent and small; they should land first. The order of
the executor slices is fixed: **S3a → S3b → S6 → S3c**.
- **Why soft A64 goes first** (amendment 4). Round 1 moved HVF executor
  logic in S3b, before S3c had built the soft A64 executor. That would have
  left the moved logic's tests stranded in HVF, where CI is off: the
  #3505/#3515 failure, and rule 16.
  - Now the soft A64 executor and the ARM binding exist, and run in hosted
    CI, before any HVF logic moves (S3b).
  - Soft A64 also has a fork and vfork venue (S6) before S3c. Some of the
    HVF executor logic S3c moves is fork-shaped: residency after a
    shared-MM vfork (`retire_detached_shared_mm_edge`) and the fork-child
    activation receipts. Its tests need that venue to run off HVF.
  - The HVF move (S3c) therefore carries **every** test of the logic it
    moves onto a carrier that can run it, in the same PR.
  - If a test still cannot be ported, the logic it covers stays in HVF
    until a later slice can carry both. Moved logic never lands without its
    test.
- *Alternative:* one combined S3b+S6+S3c PR. That lands the same tests
  together, but one PR would touch KVM, soft x86, soft A64 and HVF at once.
  Reordering keeps each PR reviewable.

S5 can run beside S3, after #3536 round 5 lands. S5 moves #3536's result
rather than redoing it. S3c depends on 2.8's admission. S5 depends on the
ledger's in-process `HostReleaseSource`, which 2.8 defines, so 2.8's types
land in the earlier of S3c and S5.

**Rule change proposed for P2a and new lanes:** a P2a cluster or a new
backend lane moves code onto these traits (or into the slice above that owns
it) and deletes the duplicate in the same PR. A move into an ISA crate that
leaves a second copy for the other ISA is sent back.

## 4. Worked check against this week's bugs

### 4.1 #3352: soft go-hello hangs on `clone`

Today: the soft carrier publishes `RootOnly` (`facade.rs:106`) and the
personality already refuses `clone` on `RootOnly` with a counted
`CloneNoExecutor` (`personality-linux/src/lifecycle.rs:1504`). But whether the
ring serves threads at all is `serves_threads()`, an environment hatch
(`personality-linux/src/abi/thread.rs:2177`, set from `LifecycleHatches`), and the ledger, mapping and
adoption paths check only the hatch. The ring creates a task that no executor
can run.

Main already has the fail-fast half: `f3b2e9ca83` added the `RootOnly`
refusal above. What remains duplicated is the hatch-only checks.

With the design: S2 makes the hatch subordinate to `PROFILE.executors`, in one
neutral place, for every backend. Go fails fast with a counted refusal instead
of hanging. S3b then gives soft A64 seats through the same executor every other
backend uses, so the thread runs. There is no soft-only fix in either step.
Witness: a two-thread fixture on the soft root, bounded by its syscall budget.

### 4.2 #3585: x86 fixed at two vCPUs

Today: five count derivations and about 35 literal sites (1.5). #3587 found
that a third x86 CPU then fails forward execution on CPU 1 (a CR3 that names a
different MM than `CurrentTask` at equal owner generation). That failure
sits in the x86 executor and binding path. Whether it is specific to the
x86 implementation has not been diagnosed.

With the design, S1 gives one `carrier_topology`, and every site reads it.
After S1 the count is limited by one constant, the CPL0 image's
`CPU_CAPACITY`, which #3587's per-CPU image work raises. S1 alone does not
give x86 a third CPU.

The CPU-1 mismatch needs its read-only diagnosis first.
- If the defect is in the executor or binding, then after S3c that is one
  implementation, already run with more than two CPUs on HVF, so a fix
  there is one fix.
- If it is an x86 mechanic (CR3 load, per-CPU image pages), it stays an
  x86 fix.

### 4.3 #3589: dash `Cannot fork` on HVF only

Today: the vfork park/wake and fork policy are already neutral
(`carrick-el1-linux`, `carrick-kernel`), and x86 KVM passes the same raw
sequence (#3591). So the refusal sits in an HVF-only copy: candidates are HVF's
fork-stock host custody, its owner-fork and process-plan adapters, or the HVF
executor's residency after a shared-MM vfork
(`retire_detached_shared_mm_edge`). The refusing site has not yet been read
with real values; this note does not claim which.

With the design, the outcome **depends on the diagnosis** (amendment 4).
The first step is a read-only pass that names the refusing site with real
values (AGENTS.md, "Diagnose before fixing").

| Diagnosis names | Outcome |
|---|---|
| HVF fork-stock host custody | S6 makes it shared code; the fix lands once, and soft A64 (fork venue from S6) witnesses it on hosted Linux arm64 |
| HVF executor residency after a shared-MM vfork | S3c makes it shared code; soft A64 already has its fork venue (S6), so the same witness runs hosted |
| the carrier VM ledger | S5, same as above |
| an HVF mechanic (an `hv_*` call, stage-2 install, GIC) | the design changes nothing: an HVF-only fix, witnessed on carrick-m4 |
| neutral code that x86 merely does not reach | a neutral fix now, with no slice needed; the #3591 x86 pass then needs a second look |

Until the diagnosis exists, this note claims only that the first three rows
*would* collapse into one fix. #3589 is fixed where the diagnosis puts it.
If that site is one of the first three, the fix brief names the slice it
will later collapse into. No slice waits on #3589, and #3589 waits on no
slice.

## 5. Risks and the HVF-only mechanics that stay

- **HVF vCPU thread affinity.** An HVF vCPU runs only on the thread that
  created it. `create_cpu` is called on the worker thread, and `CarrierCpu`
  does not need `Send`. KVM and soft accept this constraint at no cost.
- **One VM per process and `HV_NO_RESOURCES`.** The cross-process permit and
  VM-slot tables become 2.8's neutral release source. Only the
  `HV_NO_RESOURCES` → `Contended` mapping stays in HVF. The timed retry is
  deleted. A capacity holder outside Carrick is a typed refusal, pending the
  director's ruling.
- **No vCPU after first run** (`CreateAfterFirstRun`). This fits
  `RingScheduled` with fixed seats from the topology; it stops being a hidden
  contradiction once HVF publishes what it does.
- **GIC and vtimer** (`gic.rs`), `hv_vcpus_exit`, the kqueue signal pump: M,
  behind `CarrierCpu::run`/`kick_handle` and `CarrierBackend::create_vm`.
- **Stage-2 records.** HVF-only; the ledger's associated `Records` type keeps
  them out of x86 without a second ledger.
- **EL1/CPL0 stacks and `no_std`.** Nothing in the trait set runs in the guest.
  The guest still reads only the pinned `CarrierCapabilities` record; its
  layout does not change. `CarrierCpu::Image` is borrowed, never returned by
  value.
- **Sealing.** Moving `CarrierCpu`, the ledger and the capability constructor
  into `carrick-hal` widens their visibility. Each slice uses the #3503 owner
  `Seal` pattern and pins `compile_fail` doctests, as #3536 does.
- **Frame-budget rows** keyed by symbol path (`carrick-el1-image/frame_budget.rs`)
  are not touched: the moved code is host-side.
- **HVF CI is off.** Slices touching HVF need the transitional carrick-m4
  run. S3c, the largest HVF change, lands only after soft A64 runs the
  shared executor (S3b) and has a fork venue (S6). It carries its tests
  there in the same PR.
- **The HVF sticky-exit fact** (2.3.1) is unqualified. If it is not sticky,
  S3c's arm uses the pending kick SGI. Either way the witness decides, not
  this note.
- **Signed fixtures.** S1 changes the x86 CPL0 image (`CPL0_CPU_COUNT`); that
  slice takes the signed-fixture route.

## For the director

Round-2 decisions that are hard to undo or that change behaviour:

1. **A holder outside Carrick** (2.8.2) becomes a typed refusal at
   carrier boot (`HOST_CAPACITY_FOREIGN`). Today the run waits up to 10 s,
   then fails. The run-visible change is the immediate failure. The
   alternative, parking on Carrick's epoch anyway, can hang forever.
   A related ruling is needed: a **cross-run wait cycle**, where the holder
   blocks on the parked run, parks forever under the contract. Today it
   fails after 10 s. Does it need a typed verdict, and on what evidence,
   given that no timeout is allowed?
2. **The capability constructor becomes `unsafe` and ratcheted** (2.2.1).
   It is gated by a new `CarrierCapabilityMint` authority-debt family, with
   ceilings only in `carrick-hal`'s mint and the `carrick-sched-core` slot
   codec. Rust has no friend crates, so this is the strongest seal available
   for an item below both HAL and the backends. Please confirm a ratchet
   family is acceptable here. It is a rule-shaped mechanism.
3. **The arena tables change** (2.8):
   - a `release_epoch` per table;
   - an `owner_start` identity per slot;
   - an `Exiting` slot state;
   - `PERMIT_VERSION` bumped.

   Also, `vm_slots` stop being freed at cooperative release and are freed
   only on destroy or observed exit. The cross-process arena layout changes;
   the guest ABI does not.
4. Still open from round 1:
   - the rule change for P2a and new lanes (3);
   - HVF publishing `RingScheduled` (1.2);
   - merging #3504 K2's rows into `CarrierProfile`.

## Backends reached

This note changes no code. The design reaches HVF, KVM x86 CPL0, soft AArch64
and soft x86; KVM ARM, bhyve and NVMM follow as `seam`s in S8 because no
production entry selects them today (`page_profile.rs:20`).
