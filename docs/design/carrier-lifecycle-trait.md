# One neutral carrier lifecycle (#3592)

Status: design, phase 1. No production code changes with this note. The
director rules on it after an independent review by a different vendor. All
`file:line` references are at `origin/main` `e92fee4b08`, under `crates/`.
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
(`trap/vcpu_topology.rs:47`, `CreateAfterFirstRun`), yet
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
  it; no guest stack carries a new type.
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

pub struct HostCarrierLimits {            // reported by the backend, never decided by it
    pub image_cpu_capacity: NonZeroU8,    // x86: per-CPU pages in the CPL0 image
    pub hypervisor_vcpu_max: NonZeroU32,  // HVF: hv_vm_get_max_vcpu_count
}

pub fn carrier_topology(policy: Option<&dyn SchedulingPolicy>,
                        limits: HostCarrierLimits) -> CarrierTopology;

impl CarrierTopology {
    pub fn capabilities(self, profile: &CarrierProfile,
                        counter: CounterFrequency) -> CarrierCapabilities;
}
```

- `carrier_topology` is the **only** place a guest CPU count is computed:
  policy count, else `host_facts::logical_cpu_count()` (which applies
  `CARRICK_EXPOSED_CPUS`), clamped to one `MAX_GUEST_CPUS` and to
  `image_cpu_capacity`. The budget derives from the count and
  `hypervisor_vcpu_max` by one rule.
- `CarrierCapabilities::new` becomes `pub(crate)` in `carrick-guest-arch`
  behind `CarrierTopology::capabilities`, so a backend cannot construct a
  capability record by hand. (Sealing follows the #3503 owner-trait `Seal`
  pattern; a compile-fail doctest pins it.)
- `GuestVmBackend::{vcpu_budget, wait_for_vcpu_slot, reclaims}`, the
  `ThreadedEngine` copies, `Cpl0BootCarrier::cpu_count`, `CPL0_CPU_COUNT` and
  the literal `2`s all read `CarrierTopology` instead, then are deleted.
- x86 keeps a compile-time `CPL0_MAX_CPUS` (image capacity) as an ISA
  mechanic; the live count comes from the topology. That matches #3587's
  choice.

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
    /// Raw create under a ledger `Creating` generation. Contention
    /// (HV_NO_RESOURCES, a busy permit table) is `Attempt::Contended`, never
    /// an error: the caller enrols on the holder's release and reruns.
    fn create_vm(&self, seal: &Self::Seal, generation: CarrierVmGeneration,
                 topology: CarrierTopology) -> Attempt<Result<Self::Vm, CarrierError>>;
    /// Called on the worker thread that will run the CPU (HVF needs this).
    fn create_cpu(&self, vm: &LiveVm<'_, Self>, slot: CpuSlot)
        -> Attempt<Result<Self::Cpu, CarrierError>>;
    fn install_boot(&self, vm: &LiveVm<'_, Self>, boot: &Self::Boot)
        -> Result<BootFrames<Self::Cpu>, CarrierError>;
}

pub trait CarrierCpu {                           // today's CarrierCpuBackend, widened
    type Image;                                  // ISA register image (boxed, never by value on EL1/CPL0 stacks)
    type Kick: VcpuKick;
    fn load(&mut self, image: &Self::Image) -> Result<(), CarrierError>;
    fn run(&mut self, armed: &ArmedKick<'_, Self::Kick>) -> CpuExit;
    fn save(&mut self, into: &mut Self::Image) -> Result<(), CarrierError>;
    fn kick_handle(&self) -> Self::Kick;
    fn complete_pending_io(&mut self) -> Result<(), CarrierError>;
    fn physical_slot(&self) -> CpuSlot;
    fn reset_for_shutdown(&mut self) -> Result<(), CarrierError>;
}
```

`LiveVm<'g, B>` is a borrow of the ledger's `Live` generation, branded with an
invariant lifetime as in #3536 round 3, so a CPU cannot be created against a
destroyed or successor VM. `CpuSlot` is a typed index below
`topology.cpu_count`, issued by the topology, never a bare `usize`.

What each backend implements:

| Backend | `CarrierBackend` | `CarrierCpu` | `PROFILE.executors` |
|---|---|---|---|
| HVF | `hv_vm_create`, GIC, permit table, stage-2 records | `hv_vcpu_run`, `hv_vcpus_exit`, register image | `RingScheduled` (what it really does, see 1.2) |
| KVM x86 CPL0 | `KVM_CREATE_VM`, irqchip, LAPIC routes | `KVM_RUN`, `immediate_exit`, MSI re-entry | `RingScheduled` |
| soft A64 | soft stage 2, seat arbiter | block runner seat | `RootOnly` until slice S3c, then `RingScheduled` |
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

### 2.6 Typed states summary

| State | Type | Source |
|---|---|---|
| VM generation | `CarrierVmGeneration` | exists, `carrick-core-abi` |
| Live VM borrow | `LiveVm<'g, B>`, invariant `'g` | new, #3536 pattern |
| Custody brand | `CarrierCustodyBrand::Seal` (carrier-private) | exists in #3536, moved |
| CPU slot | `CpuSlot` (below `CpuCount`) | new |
| Contention | `Attempt`/`Rerun`/`ReleaseTicket` | exists, `carrick-sched-core/src/refusal.rs` |
| Executor admission | `Admission{Granted, Pending}` | exists, `vcpu_sched.rs:42` |
| Execution authority | `ThreadExecutionLease`, `ExecutionGeneration`, `ResidencyGeneration`, `ExactHardwareKick` | exist |
| What the carrier can do | `CarrierProfile` (K2 `ImplementedPolicies`) | #3504, renamed |

No new contention, generation or brand type is invented where one exists.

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

## 3. Migration order

Each slice deletes a duplicate, is red-first on the production entry point,
and states which backends it reaches. Sizes are coherent landables, not line
caps.

| Slice | Content | Deletes | Early consumer |
|---|---|---|---|
| **S1 Topology** | `CarrierProfile`, `HostCarrierLimits`, `carrier_topology`, sealed capability constructor; one `MAX_GUEST_CPUS` | 3 clamps, 5 `CarrierCapabilities::new` sites, `CPL0_CPU_COUNT` as a count, ~25 literal `2`s, 2 capability publication routes | **#3585** (rebase #3587 onto it: its `host_guest_cpu_count` is `carrier_topology`) |
| **S2 Thread admission** | ring thread service keys on `ThreadExecutors`: `serves_threads()` is true only when the carrier is not `RootOnly` (`thread_ledger.rs:73`, `carrier_lifecycle.rs:206`, `vcpu_loop/thread_adoption.rs:471`, `personality-linux/src/lifecycle.rs:1119/1784`) | the environment-only hatch as the deciding input | **#3352** (counted refusal instead of a hang) |
| **S3a CPU trait** | move `CarrierCpuBackend` → `carrick_hal::CarrierCpu`; KVM and soft x86 move over | x86-local trait | — |
| **S3b One executor** | `CarrierExecutor<C>`; HVF implements `CarrierCpu`; one task-binding directory | `HvpatchPersistentExecutor` (~930), `Aarch64PersistentCarrier`, one of two bindings | #3589 (see 4.3) |
| **S3c Soft A64 seats** | soft A64 implements `CarrierCpu` over its seats, runs in the pool, publishes `RingScheduled` | `run_single_process` single-root loop, `SOFT_CARRIER_ACTIVE` | **#3352** (threads run) |
| **S4 Boot sequence** | neutral boot, peer start and worker handoff over `CarrierBackend`; `ExecutionBackend` gains soft variants chosen in `prepare` | soft x86 `boot`/`start_initial_peer`/`into_worker_parts` (~275, with their drift) | **#1486** soft x86 L4/L5 |
| **S5 Ledger** | #3536's ledger moved to `carrick-hal` with `type Records`; x86 and soft teardown through `commit_destroy` | drop-order teardown, `Cpl0HostCustody` `Drop` protocol | — |
| **S6 Fork stock** | `HostForkStock`; then fork for soft A64 | one of two host custodies | #3589 witness on soft A64 |
| **S7 Exec** | one staging protocol; HVF's VM-rebuild exec branch deleted | ~600 protocol lines on one side | soft A64 exec |
| **S8 Retire engine lanes** | KVM x86 `X86EngineCore` lane, `ThreadedEngine` M:N and host-fork methods; bhyve, NVMM and KVM ARM as `seam`s on the new traits | the older x86 lane | — |

S1 and S2 are independent and small; they should land first. S3a must precede
S3b and S3c. S5 can run beside S3. #3536 lands as written: S5 moves its result
rather than redoing it.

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
of hanging. S3c then gives soft A64 seats through the same executor every other
backend uses, so the thread runs. There is no soft-only fix in either step.
Witness: a two-thread fixture on the soft root, bounded by its syscall budget.

### 4.2 #3585: x86 fixed at two vCPUs

Today: five count derivations and about 35 literal sites (1.5). #3587 found
that a third x86 CPU then fails forward execution on CPU 1 (a CR3 that names a
different MM than `CurrentTask` at equal owner generation). That failure is
x86-executor-specific because the x86 executor and binding are a separate
implementation.

With the design: S1 gives one `carrier_topology`, and every site reads it, so
the count fix is one function. The CPU-1 mismatch is an executor and binding
defect; after S3b the executor and binding are one implementation, already
exercised with more than two CPUs on HVF, so a fix there is one fix. Until
S3b lands, #3587's blocker stays an x86 bug and needs its read-only diagnosis
first.

### 4.3 #3589: dash `Cannot fork` on HVF only

Today: the vfork park/wake and fork policy are already neutral
(`carrick-el1-linux`, `carrick-kernel`), and x86 KVM passes the same raw
sequence (#3591). So the refusal sits in an HVF-only copy: candidates are HVF's
fork-stock host custody, its owner-fork and process-plan adapters, or the HVF
executor's residency after a shared-MM vfork
(`retire_detached_shared_mm_edge`). The refusing site has not yet been read
with real values; this note does not claim which.

With the design: each candidate becomes shared code (S3b executor, S6 fork
stock, S5 ledger), so the fix lands once and soft A64, once it has a fork venue
(S3c/S6), witnesses it on hosted Linux arm64. Before those slices land, #3589
is fixed where it is and the fix brief should name the duplicate it will later
collapse into.

## 5. Risks and the HVF-only mechanics that stay

- **HVF vCPU thread affinity.** An HVF vCPU runs only on the thread that
  created it. `create_cpu` is called on the worker thread, and `CarrierCpu`
  does not need `Send`. KVM and soft accept this constraint at no cost.
- **One VM per process and `HV_NO_RESOURCES`.** HVF's admission, retry and
  cross-process permit table (`trap/vcpu_admission.rs:347–620`) stay in HVF,
  expressed as `Attempt::Contended` from `create_vm`/`create_cpu`, never an
  error or a loop.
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
- **HVF CI is off.** Slices touching HVF need the transitional carrick-m4 run;
  S3b is the largest HVF change and should carry its tests to soft A64 (S3c)
  so later slices are witnessed in hosted CI.
- **Signed fixtures.** S1 changes the x86 CPL0 image (`CPL0_CPU_COUNT`); that
  slice takes the signed-fixture route.

## Backends reached

This note changes no code. The design reaches HVF, KVM x86 CPL0, soft AArch64
and soft x86; KVM ARM, bhyve and NVMM follow as `seam`s in S8 because no
production entry selects them today (`page_profile.rs:20`).
