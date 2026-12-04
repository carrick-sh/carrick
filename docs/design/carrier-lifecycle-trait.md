# One neutral carrier lifecycle (#3592)

Status: design, phase 1. No production code changes with this note. The
director rules on it after an independent review by a different vendor. All
`file:line` references are at `origin/main` `e92fee4b08`, under `crates/`.
The round-2 sections (2.2.1, 2.3.1, 2.5.1, 2.8) cite `origin/main`
`213602942`. #3536 is cited at its head `3f21075d74`. The round-3 and
round-4 rewrites of 2.8 and inventory 1.10 cite `origin/main` `d287471a5`.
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
| 2. A named host release source for `Contended`, with its enrol, probe-once and rerun operation | 2.8 | *Superseded in round 3: VM capacity now uses a per-user host ledger, not the arena's `vm_slots`.* Round 2 had two arena sources: the permit budget, and Hypervisor.framework VM capacity (`vm_slots`, made a true residency ledger). A release epoch is woken through `carrick-host::shared_word`. Holder exit is observed by a register-then-verify exit watch. The operation is release leases, enrol, probe once, park, rerun. The timed retry is deleted. Foreign-only capacity is a typed refusal, escalated to the director. |
| 3. Who arms and disarms the kick, and in what order | 2.3.1 | `arm_run_kick`/`disarm_run_kick` are kept. The executor owns them. A linear `ArmedKick` token (owning a kick-handle clone, borrowing nothing) orders arm, then the final checks, then `run`, and its drop disarms. |
| 4. #3589 conditional on its diagnosis; moved logic lands with its tests | 3, 4.3 | #3589's outcome is a table keyed on the diagnosis. The executor slices run S3a → S3b (soft A64 joins the shared executor) → S6 (soft A64 fork venue) → S3c (HVF moves, with every test of moved logic ported in the same PR). |

The #3536 round-5 ruling (`Destroying { Releasing { owner } }`;
`DestroyInFlight` is "not now") is folded into the ledger in 2.5.1.

### Round 3 (Codex round-2 review, 2026-12-04): section 2.8 only

The director accepted round 2 except for two P0s in 2.8. S1 does not depend
on 2.8 and has started separately (#3598). 2.8 must close before S3 or S5
depends on it.

| P0 | Fix | Where |
|---|---|---|
| 1. The per-run arena's `vm_slots` cannot see other Carrick runs | Hypervisor.framework capacity moves to a **host ledger**: one `MAP_SHARED` file per user in the passwd home's cache directory (not `/tmp`, which is cleaned and can be squatted), keyed by the boot session, with no owning process. It has typed row states (`Free`, `Claiming`, `Resident`, `Exiting`), one row per VM, never per vCPU. Only the claim's winner writes a generation-tagged start identity. Init alone takes `flock`, and crash reclaim is register-then-verify. Every verdict and park first checks the release count against the last probe's baseline. `vm_slots` leaves the arena. `HOST_CAPACITY_FOREIGN` now means "no live Carrick holder in the user's host ledger". | 2.8.1, 2.8.2 |
| 2. Joining the exit watcher can wait on a live holder | The watcher waits on one host set that always contains a level-triggered **cancel** (kqueue `EVFILT_USER`, or a Linux `eventfd` beside the pidfds), and blocks nowhere else. The order is: wait on the word, fire the cancel, join, drop the set. A wake is typed `Released` or `HoldersChanged`, so a wake with no release never re-probes the hypervisor. | 2.8.3 |

The witnesses (2.8.5) include a live holder destroying its VM while the
waiter is parked: hosted as component witness W1, and on HVF by `dtrace`
`stop()` on the holder after its release. The cross-run case is W3.

An independent read-only pre-review of the first round-3 draft found five
more P0s. All are closed in 2.8:
- a release lost between a `HoldersChanged` wake and the new ticket (W8);
- a wrong `HOST_CAPACITY_FOREIGN` when the sole holder leaves between the
  probe and the verdict (W7);
- racing claimers corrupting the start identity (W9);
- a dead `Claiming` owner's capacity coming back with no release edge;
- vCPU creation with no row rule, which could deadlock two runs. A row is
  now a VM, and vCPU `HV_NO_RESOURCES` is a typed refusal pending S3c's
  probe.

### Round 4 (director ruling on the Codex round-3 review, 2026-12-04): section 2.8 only

Round 3's two remaining P0s both came from rows built of several words
written in sequence (`owner`, then `start`, then `released`), so a reader
could see a half-made row. Round 4 removes the intermediate states instead
of patching their windows:

| Ruling | Round 4 | Where |
|---|---|---|
| 1. A claim is one CAS | A row is one `AtomicU64`: `pid:22 \| ident:18 \| gen:24`. A claim is one CAS from `Free{gen}` to `Held{pid, ident, gen}`. `ident` is the low bits of the owner's per-boot process serial (Darwin `p_uniqueid`, Linux pidfs inode), read before any CAS. `Claiming`, `Exiting` and the `start` word are gone. | 2.8.1 |
| 2. Free and count in one step | A free or a reclaim is one CAS to `Free{gen + 1}`. The release epoch is the 128 row generations. The `released` counter is gone. An abandon (after a failed create) leaves `gen` alone. | 2.8.1 |
| 3. The foreign verdict compares snapshots | `HOST_CAPACITY_FOREIGN` only if no row is held at the verdict snapshot and no generation moved since the pre-probe baseline. A proof is given. One refinement: a row held at the baseline and since abandoned does not block the verdict, because the literal rule can livelock two foreign-blocked runs (W4 mutant (b)). Flagged for the director. | 2.8.2 |
| 4. W-crash and W-race | Each is shown as round 3's failing interleaving beside round 4's, where the failing observation has no encoding. Both are hosted witnesses, with W1 to W9 kept. | 2.8.5 |

An independent pre-review of this draft found one more protocol P0 and two
witness defects, all closed:
- Production creates the VM and its GIC as one attempt, and drops the VM
  when the GIC fails (`carrick-vmm-hvf/src/trap.rs:1173–1186`). Read as an
  abandon, that drop let a waiter return a wrong `HOST_CAPACITY_FOREIGN`.
  It is now a free, enforced by a linear `ClaimedRow` → `CreatedRow`, and
  the run that frees adjusts its own baseline so it cannot spin (W10).
- W-crash now states its count model and a parked case, so a correct
  implementation passes and the uncounted-reclaim mutant fails.
- W4 now orders B's claim before A's baseline, so its literal-rule mutant
  fails on every schedule.

**What one word cannot carry:** the wake. `shared_word` waits on a 32-bit
word, a row is 64 bits, and a waiter needs one word for 128 rows. So a
separate 32-bit `doorbell` stays. It carries no authority: every decision
rereads the rows, and 2.8.2 shows which lost rings are covered by the exit
watcher (all but a new claimer that dies before ringing, which is the
existing non-Carrick-release limit). Generation wrap is at 2^24 per row;
2.8.1 states what a wrap could cost.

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

### 1.10 Host contention mechanisms (rounds 3 and 4, for 2.8)

| Mechanism | Path | Used by 2.8 as |
|---|---|---|
| Per-run kernel arena, an unlinked per-pid temp file | `carrick-kernel-arena/src/arena.rs:1`, `:120–145` | keeps `permits` (per run); loses `vm_slots` (`:61`) |
| Permit slot pack and `free_exact` | `arena.rs:82–86`; `carrick-vmm-hvf/src/trap/vcpu_admission.rs:539` | the permit table keeps both. The host ledger keeps `free_exact`'s exact-word CAS, but its row word is a new codec (`pid \| ident \| gen`): the permit pack has no identity and no per-row generation, and its `STATE_ACQUIRING` bit is the intermediate state round 4 removes |
| HVF reading `vm_slots` from the arena | `vcpu_admission.rs:403–412` `new_shared_global_vm` | deleted; replaced by the host ledger |
| Timed `HV_NO_RESOURCES` retry | `vcpu_admission.rs:823–849`, `:928–930` | deleted |
| Cross-process shared-word wait and wake, on a **32-bit** word | `carrick-host/src/shared_word.rs:9–13`, `:77`; Darwin page-keyed `SHARED` ops `carrick-host/src/ulock.rs:6–18` | the ledger's `doorbell`, unchanged. It cannot wait on a 64-bit row, nor on 128 words, so the doorbell is separate and carries no authority (2.8) |
| Process start time, `pbi_start_tvsec/usec` | `carrick-observability/src/probes.rs:202–204`; `carrick-xtask/src/lease_supervisor/macos_scope.rs:366` | **not used** for `ident`: microsecond (Darwin) and 10 ms tick (Linux `/proc`) start times can collide on a fast pid reuse. `ident` reads the per-boot serial instead (`p_uniqueid`, pidfs inode), a small new `carrick-host::host_proc` read |
| Per-uid 0700 rendezvous directory helpers; the reason not to use `$TMPDIR` | `carrick-kernel/src/kernel/debug/endpoint.rs:1–37`, `:296–322` | helpers moved to `carrick-host::rendezvous`, with a passwd-home base for the ledger |
| Passwd home lookup (`getpwuid`) | `carrick-xtask/src/ci_scaler/mac.rs:844` (tooling only) | the ledger directory's base; a small `carrick-host` helper |
| Process exit by pidfd | `carrick-portable/src/lib.rs:2086` `process_exit_fd` | Linux exit watch |
| kqueue `proc_exit` and `user` events | `carrick-host-bsd/src/kqueue.rs` (`proc_exit`, `user`); the register-then-watch shape at `carrick-kernel/src/dispatch/sysv.rs:6549` | Darwin and FreeBSD exit watch and cancel |
| HVF lifecycle USDT (`vm-destroy-begin/end` phases) | `carrick-observability/src/probes.rs:5659` | fires before the row free, so S3c adds `carrier-vm-released` after it, with `carrier-admission-parked`, `-reclassify` and `-gen-wrap` |

No existing runtime mechanism is host-wide per user, so the ledger file is new. Its
directory, its exact-word CAS, its wake and its exit watches are
existing code. The row-word codec and the per-boot serial read are new.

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
  It takes explicit `CARRICK_EXPOSED_CPUS` when present, otherwise the image's
  fixed default or the host logical count, and clamps it to `MAX_GUEST_CPUS`,
  the image's `CPU_CAPACITY`, and `per_vm_vcpu_max`. The stamped budget equals
  that resulting seat count. `carrick-hal` already depends on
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
     `per_vm_vcpu_max`. That host measurement only clamps the topology's
     seat count. It is never stamped as a budget. A separate host vCPU
     admission ceiling may still permit spare executors above guest seats.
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
| Host carrier contention | `HostAttempt`/`HostReleaseTicket`/`ProbeBaseline`/`HostWake` over `HostReleaseSource`; `HostVmRowWord::{Free, Held}`; linear `ClaimedRow`/`CreatedRow`; `WatchArm`/`WatcherEnd`; reuses `InvariantKind` | new, 2.8 (guest `ReleaseTicket` is bound to a zone object queue) |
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

### 2.8 Host contention and its wake edge (amendment 2, round 4)

Round 1 said that `create_vm`/`create_cpu` would return
`carrick-sched-core`'s `Attempt::Contended`. That cannot work. `Attempt`
carries only a `ReleaseCause` (`refusal.rs:46–55`). Its ticket is minted
from a guest-zone object queue, and carrier creation runs before the zone
exists. Today HVF holds the vCPU permit across a timed retry
(`vcpu_admission.rs:928–930`): 25 ms parks inside a 10 s budget
(`:823–849`). The 25 ms park is the only cross-process wake, because "that
process's notify can't reach this process's condvar". The contract below
replaces it.

**Round 4 changes** (director ruling on the Codex round-3 review). Round 3
built each row from three words written in sequence (`owner`, then `start`,
then the ledger-wide `released`), so a reader could see a half-made row.
Round 4 removes the intermediate states instead of patching their windows:

| Round-3 P0 | Round 3 said | Round 4 says |
|---|---|---|
| A claimer that dies before publishing `start` can park a waiter forever | A claim was `owner: Free → Claiming(pid, g)`, then a separate store of `start`. Dead between the two, with its pid reused, the row looked like a live claimer with no identity to check. | **A claim is one CAS** from `Free{gen}` to `Held{pid, ident, gen}`. The claimer computes `ident` once, when it opens the ledger, before any CAS. There is no `Claiming` state and no `start` word. A row is either free, or held with a full identity that a reader can verify. |
| The foreign verdict can race the release accounting | A free cleared the row, then incremented `released`. A classifier between the two saw neither the holder nor the release. | **Freeing a row and counting its release are one CAS:** `Held{pid, ident, gen} → Free{gen + 1}`. The release epoch is the vector of the 128 row generations. There is no `released` counter. A reader sees the row held, or sees its generation moved, never neither. |
| The watcher counted a dead `Claiming` row inconsistently | `Claiming` reclaims were a release in one place and not in another. | There is one reclaim, and it is the same CAS as a free. It always moves the generation. |

`HOST_CAPACITY_FOREIGN` is now: no row is held at the verdict snapshot,
and no row's generation moved since the snapshot taken before the probe
(2.8.2 gives the rule and its proof). Anything else is "not now": enrol,
park, rerun.

**What one word cannot carry, and why.** The wake. A waiter must park on
one word that every row transition changes. `carrick-host::shared_word`
waits on a **32-bit** word (`shared_word.rs:9–13`: Linux `FUTEX_WAIT`
compares a `u32`, and the Darwin and FreeBSD paths take the same `u32`).
A row is 64 bits, and there are 128 of them. Darwin has no wait on several
addresses at once, and Linux's `futex_waitv` is Linux-only. So the ledger
keeps one separate 32-bit `doorbell`. It carries **no authority**: every
decision rereads the row words, and the doorbell only says "reread". 2.8.2
shows that a doorbell lost to a crash costs no wake that the protocol
promises.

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
/// The 128 row generations read before the last hypervisor probe: the
/// release epoch the verdict and every wake compare against (2.8.2).
pub struct ProbeBaseline { generations: [RowGeneration; 128] }   // fields private to carrick-hal
/// Why a park returned. `Released` means some row's generation moved past
/// the baseline: rerun the probe. `HoldersChanged` means only claims or
/// abandons happened: reclassify without calling the hypervisor.
pub enum HostWake { Released, HoldersChanged }
pub trait HostReleaseSource: sealed::Sealed {   // implementors live in carrick-hal only
    /// Read the doorbell, then the rows (`Acquire`). Taken at step 3 of
    /// 2.8.2, before the probe; the only baseline constructor.
    fn baseline(&self) -> (ProbeBaseline, HostReleaseTicket);
    /// A new ticket against the same baseline (after `HoldersChanged`).
    fn observe(&self, baseline: &ProbeBaseline) -> HostReleaseTicket;
    /// Block until the doorbell differs from the ticket's (at once if it
    /// already does), discharging the ticket. No timeout. An `Err` is a
    /// broken invariant (an exit watch that cannot be registered for a
    /// reason other than "already gone"), never contention.
    fn park(&self, ticket: HostReleaseTicket) -> Result<HostWake, InvariantKind>;
}
```

The in-process ledger of 2.5.1 is the trivial instance: one process, no
exit watch, and a baseline that never matters. Every wake reruns the
operation, so it reports `Released`.

#### 2.8.1 Two resources, two scopes

Today's code mixes two resources. They have different scopes, so they get
different tables:

| Resource | Scope | Table | Contended when | Wake word bumped by |
|---|---|---|---|---|
| Carrick's admission budget (soft ceiling 120, `vcpu_admission.rs:60`) | one run: its holders are the run's own processes | per-run arena `permits` (`arena.rs:52`), unchanged in place | the permit table is full | any permit free |
| Hypervisor.framework VM capacity (about 127 VMs machine-wide, `vcpu_admission.rs:40–50`) | the machine: every Carrick run, and non-Carrick users of the framework | the **host ledger** (new, below) | `hv_vm_create` returns `HV_NO_RESOURCES` | every row transition (2.8.2) |

The permit budget is per run by design: it throttles one fork tree's
creation storm. Its holders and its waiters are processes of the same run,
so the arena's word is a real wake for it. Hypervisor.framework capacity is
not per run, so its ledger cannot live in the arena.

**The host ledger.** One file-backed `MAP_SHARED` region that every run of
a user maps.

- **Path.** `<home>/Library/Caches/carrick/hvf-vm-ledger.v2` on Darwin,
  and `<home>/.cache/carrick/hvf-vm-ledger.v2` elsewhere. Round 3's `.v1`
  layout was never built; the name moves with the layout anyway, so that
  two layouts can never share one file. `<home>` is
  `getpwuid(getuid())->pw_dir`, read from the passwd database and never
  from `$HOME`. It is the same for every process of the uid, whatever its
  environment, `sudo` setting or harness. That is the reason the kernel
  debug endpoint gives for not using `$TMPDIR`
  (`carrick-kernel/src/kernel/debug/endpoint.rs:1–37`).
  - **Not `/tmp`.** macOS's periodic `/tmp` cleaning can delete a file that
    a long-lived holder maps but no longer touches, which splits the
    rendezvous. And another uid can squat `/tmp/carrick-kernel-<uid>` and
    deny every run. A home cache directory has neither problem.
  - **Rendezvous helpers.** The directory helpers (`create_private_dir`,
    which re-applies 0700 below a shared parent; `endpoint.rs:296–322`)
    move to `carrick-host::rendezvous` and gain a passwd-home base. They are
    moved, not copied. A test-only base override, behind `cfg(test)` and the
    hosted harness feature, lets two processes share one temp base.
- **Trust boundary: the uid.**
  - The directory is 0700 and the file 0600. On open, both are checked with
    `fstat`/`fstatat`: owner uid equal to `getuid()`, the exact mode, and a
    regular file opened with `O_NOFOLLOW`. A mismatch is
    `Refused(HOST_LEDGER_INVALID)`. Another user cannot forge, erase or
    squat the ledger.
  - The cost is that **another user's Carrick runs are invisible** and count
    as foreign.
  - `carrick trace` keeps its traced child under the caller's uid
    (`carrick-cli/src/trace_cli.rs:9–27`), so tracing does not split the
    ledger. A plain `sudo carrick run` does, because it runs as root with
    root's home. That is escalated in the "For the director" list, with the
    alternative.
- **The ledger is never moved under a live mapping.** Every `baseline` and
  `observe` compares the path's device and inode with the mapped fd's. A
  mismatch means someone replaced the file under live holders, and the
  result is `Refused(HOST_LEDGER_INVALID)`. Rerunning against a different
  file would give wrong verdicts.
- **Host identity.** The header records the boot session:
  `kern.bootsessionuuid` on Darwin and `/proc/sys/kernel/random/boot_id` on
  Linux. A file from an earlier boot is reset: no process from that boot
  can still hold capacity. FreeBSD has no boot UUID. `kern.boottime` moves
  when the wall clock is stepped, so it is not used. A FreeBSD hypervisor
  backend with a shared budget would need its own boot identity first. None
  exists today; only HVF reports a shared budget.
- **Layout** (`#[repr(C)]`; size, alignment and every offset pinned as
  literals, as in 2.2.1):

  ```rust
  #[repr(C, align(8))]
  struct HostVmLedger {               // size 1056, align 8
      magic: AtomicU32,               // @0; published last, Release
      layout: AtomicU32,              // @4; 2; a new layout is a new file name
      boot_session: [u8; 16],         // @8
      doorbell: AtomicU32,            // @24; the shared_word every waiter parks on; no authority
      parked: AtomicU32,              // @28; waiters inside park; diagnostic, read by zonedump and the witnesses
      rows: [AtomicU64; 128],         // @32; one word per VM, never per vCPU; 128 > the measured 127-VM ceiling
  }
  ```

  Round 3's `next_generation`, `released` and per-row `start` words are
  gone. Each is now a field of the row word.

- **The row word.** One `AtomicU64`, decoded only through
  `HostVmRowWord::decode(u64) -> Result<HostVmRowWord, InvariantKind>`:

  | Bits | Field | Width | Why that width |
  |---|---|---|---|
  | 0–21 | `pid` | 22 | Linux's `PID_MAX_LIMIT` is 2^22, so every Linux pid is below it; Darwin's `PID_MAX` is 99,999. `pid == 0` means `Free`: no user process has pid 0. |
  | 22–39 | `ident` | 18 | the low 18 bits of the owner's per-boot process serial (below) |
  | 40–63 | `gen` | 24 | the row's release count (below) |

  ```rust
  pub enum HostVmRowWord {
      Free { gen: RowGeneration },                                   // pid == 0 and ident == 0
      Held { pid: HostPid, ident: StartIdent, gen: RowGeneration },  // pid != 0
  }
  ```

  A word with `pid == 0` and `ident != 0` is non-canonical. Decoding it
  returns `Refused(HOST_LEDGER_INVALID)`. Only the codec in `carrick-hal`
  encodes a word.

- **The start identity.** `ident` is not a mixing hash. It is the low 18
  bits of a **per-boot, monotonic process serial**: Darwin's `p_uniqueid`
  (`proc_pidinfo(PROC_PIDUNIQIDENTIFIERINFO)`), and on Linux the pidfs
  inode of a pidfd (`fstat(pidfd).st_ino`, Linux 6.9 and later). Both are
  unique for the life of a boot.
  - Today's start-time reads (`pbi_start_tvsec/usec`,
    `carrick-observability/src/probes.rs:202–204`) are not used. Two
    processes can share a microsecond, and Linux's `/proc` `starttime` has
    a 10 ms tick.
  - **A false "alive" verdict needs two coincidences:** the dead owner's
    pid is reused, *and* the reusing process's serial is the dead owner's
    plus an exact multiple of 2^18. That means 262,144 process creations
    between the two, landing on the same pid. The consequence is bounded:
    the row is treated as held by the stranger, the exit watch fires when
    the stranger exits, and the row is reclaimed then.
  - On a Linux kernel without pidfs (before 6.9), `HostVmLedger::open`
    returns `Refused(HOST_LEDGER_UNSUPPORTED)`. Linux uses the ledger only in
    the hosted component witnesses, never in production (2.8.4). Those
    witnesses record the runner's kernel version.

- **Row transitions.** Each is one compare-exchange on one row word. There
  is no other write to a row.

  | Transition | From → to | Who | Moves `gen` | Then |
  |---|---|---|---|---|
  | **claim** | `Free{g}` → `Held{me, ident, g}` | a prober, before `hv_vm_create` | no | ring the doorbell |
  | **abandon** | `Held{me, ident, g}` → `Free{g}` | the same prober, only when `hv_vm_create` itself returned an error | no: no VM ever existed | ring the doorbell |
  | **free** | `Held{me, ident, g}` → `Free{g+1}` | the holder, after `hv_vm_destroy` returns | **yes** | ring the doorbell |
  | **reclaim** | `Held{p, i, g}` → `Free{g+1}` | anyone who proved the owner dead (register, then verify) | **yes** | ring the doorbell |

  - **Claiming a row** writes the full identity in the same instruction
    that takes the row. A loser's CAS fails and writes nothing.
  - **Every CAS expects an exact word**, like today's `free_exact`
    (`vcpu_admission.rs:539`). A holder's own free and a reclaim cannot
    both win, and only the winner moves `gen`.
  - **Abandon does not move `gen`.** It runs only after `hv_vm_create`
    returned an error, so the row never held a VM. 2.8.2's verdict relies
    on that: an abandoned row is evidence that its claim held nothing.
  - **A created VM leaves only by a free.** Production creates the VM and
    its in-kernel GIC as one attempt, and drops the VM when the GIC fails
    (`carrick-vmm-hvf/src/trap.rs:1173–1186`). That drop follows a
    *successful* `hv_vm_create`, so it is a **free** (`gen` + 1), never an
    abandon. Types enforce it: a claim returns a linear `ClaimedRow`, whose
    only exits are `abandon()` and `created() -> CreatedRow`; a
    `CreatedRow`'s only exit is `free()`. The HVF backend calls `created()`
    the moment `hv_vm_create` returns `Ok`, before the GIC call.
  - **No `Exiting` state.** Cooperative release at exit frees only permits.
    The `ManuallyDrop` VM (`hvf_aarch64_engine.rs:1402`) lives until the
    process exits, and its row stays `Held` until that exit is observed and
    reclaimed. A held row with a live, matching owner is a holder, whether
    or not the owner still runs guest code.
  - **A crash can leave only `Held` with a full identity.** There is no row
    word that means "claimed, identity unknown".

- **Generation wrap.** `gen` counts modulo 2^24 and wraps from
  2^24 − 1 to 0 with no special state. A retired row would leak a VM of
  capacity until reboot, so there is none.
  - A comparison misses releases on row *r* only if *r* was freed exactly
    a multiple of 2^24 times (16,777,216) between two consecutive reads of
    *r* by one classifier. Consecutive reads are the baseline and the
    verdict snapshot, which one hypervisor call separates, or two
    snapshots that one wake separates. Each free needs a completed
    `hv_vm_create` and `hv_vm_destroy` on that row.
  - What a missed release would do: the classifier returns
    `HOST_CAPACITY_FOREIGN` (a typed refusal before any guest instruction),
    or reports `HoldersChanged` instead of `Released`. The waiter then
    re-parks, and boots at the next Carrick event. Nobody else's row is
    affected: a free or reclaim expects an exact word, including the pid
    and identity, and a claim takes any free row.
  - A wrap is counted by the USDT event `carrier-admission-gen-wrap`, so
    `carrick trace` shows how close a host comes.

- **Owner and lifetime.** No process owns the file. Each row is owned by the
  process that claimed it. The file is never unlinked: unlinking a live
  rendezvous splits it, and AGENTS.md forbids unlinking a live lock file
  for the same reason.
  - **Init and reset** take `flock(LOCK_EX)` on the ledger's own fd. Under
    it, the opener `ftruncate`s a short file, and resets every row to
    `Free{0}` when the magic is absent or the boot session differs. The
    magic is published last. The lock covers only this nonblocking section.
    A crash inside it releases the `flock` in the kernel, and the next
    opener redoes the idempotent init.
  - **Steady state** uses atomics only. No lock is held across a
    hypervisor call or a park.
- **Crash cleanup.** A dead owner's rows are reclaimed by whoever next sees
  them: a classifier verifying the holder set (2.8.2), or a parked waiter's
  watcher (2.8.3). Liveness is always *register, then verify*: register the
  pid's exit watch (which pins the pid on Linux), then read the live
  serial and compare it with `ident`. `ESRCH`, a fired watch or a mismatch
  proves the owner dead, because serials are never reused within a boot.
- **The arena loses `vm_slots`.** `ArenaLayout::vm_slots` (`arena.rs:61`)
  and `PermitRegion::new_shared_global_vm` (`vcpu_admission.rs:403–412`) are
  deleted, and `ARENA_VERSION` goes to 8. The permit section gains its
  `wake_word`, and `PERMIT_VERSION` goes to 2. Round 2's `owner_start` and
  `Exiting` are not moved anywhere: the row word's `ident` replaces the
  first, and the second is not needed.

**The doorbell.** A ring is a `Release` increment of `doorbell`, then
`carrick_host::shared_word::wake(&doorbell, all)`
(`carrick-host/src/shared_word.rs:77`). It is a 32-bit word at a 4-byte
aligned offset (24) of a file-backed `MAP_SHARED` mapping, which is what
`shared_word` requires.
- On Darwin this is `os_sync_wake_by_address_any/all` with the `SHARED`
  flag, which keys on the physical page (`carrick-host/src/ulock.rs:6–18`).
  Two processes that map the same file independently therefore meet on one
  key. Carrick already relies on that for guest `MAP_SHARED` files across
  host processes.
- On Linux it is a non-private `futex`, keyed on inode and offset.
- A park is `shared_word::wait(&doorbell, ticket.doorbell, 0)`: no timeout,
  and the loop continues only while the word still equals the ticket's.
- The doorbell wraps at 2^32. A wait misses a ring only if exactly 2^32
  rings land between the ticket's read and the kernel's compare, and the
  kernel's compare is atomic with the sleep.

**An unqualified host fact.** Reclaiming a row on the observed exit
assumes Hypervisor.framework has already returned that process's capacity
when `NOTE_EXIT` fires. If the release is later, the reprobe gets
`HV_NO_RESOURCES` with nothing left to ring the doorbell. That is a lost
wake, or a wrong `HOST_CAPACITY_FOREIGN` verdict.
- S3c qualifies the fact first with a standalone HVF probe: fill to
  capacity, SIGKILL one holder, then call `hv_vm_create` immediately on
  `NOTE_EXIT`.
- The same probe qualifies four more Darwin facts the ledger rests on:
  - a `SHARED` wait in one process is woken by a `SHARED` wake in an
    unrelated process that mapped the same file by path, not by
    inheritance;
  - `EVFILT_PROC`/`NOTE_EXIT` registers on, and fires for, an unrelated
    process of the same uid;
  - `proc_pidinfo(PROC_PIDUNIQIDENTIFIERINFO)` returns another same-uid
    process's `p_uniqueid`, and two processes started back to back on a
    reused pid get different values;
  - registering `NOTE_EXIT` on an exited but unreaped owner (a zombie)
    either fails with `ESRCH` or fires at once, and `proc_pidinfo` on it
    does not report a live matching serial. Otherwise a zombie owner reads
    as `Watching` and never fires, and the waiter parks until it is reaped;
  - **`hv_vcpu_create` never returns `HV_NO_RESOURCES` in a process whose
    `hv_vm_create` succeeded**, below the per-VM maximum. The 127 ceiling
    counts VMs: 508 vCPUs ran at 127 VMs (`vcpu_admission.rs:40–50`). 2.8.2
    relies on this fact.
- If any fact fails, S3c is blocked until a real host edge is found. The
  note does not paper over it with a retry.

#### 2.8.2 The operation

This is the AGENTS.md contention rule, made concrete for `HV_NO_RESOURCES`
from `hv_vm_create`. The permit-full case is the same, over the per-run
`permits` table, with the run's own processes as holders.

**A row is a VM, never a vCPU.** Only `create_vm` claims a row.
`create_cpu` claims none.
- An `HV_NO_RESOURCES` from `hv_vcpu_create`, below the per-VM maximum, in a
  process whose VM exists, is `Refused(InvariantKind { domain:
  "carrier-admission", code: VCPU_CAPACITY_AFTER_VM })`. It contradicts the
  measured fact that S3c's probe qualifies (2.8.1).
- *Why not park:* a vCPU waiter already holds its VM's capacity. Two such
  runs would each see the other as a live holder and park forever.
- If the probe shows the fact is false, S3c is blocked, and vCPU contention
  is redesigned as "roll back the VM, then wait as a VM waiter". That design
  has its own livelock question, so it is not adopted on speculation.

**The steps.**

1. **Keep the owned operation:** the 2.5.1 ledger's `Creating(g)` and the
   `CpuSlot`.
2. **Release your leases.** Free this attempt's unregistered permit. That
   bumps only the per-run permit word. A waiter enters the park with no
   permit and no ledger row, so waiters never wait on one another.
3. **Take the baseline:** `(B, ticket) = vm_source.baseline()`. It reads the
   doorbell, then the 128 rows (`Acquire`). `B` is their generations. It is
   taken after step 2 and before step 4.
4. **Probe once.** Acquire the permit **first**. A full permit table is the
   per-run case and parks holding no row. Then **claim** a free row (one
   CAS, ring), and run one creation attempt: `hv_vm_create`, then the GIC.
   - Both `Ok`: the row stays `Held`; no further write. The result is
     `Ready`, and the ticket is discharged as `OperationCompleted`.
   - `hv_vm_create` fails with another error: **abandon** the row (ring),
     and the result is `Refused`, as today.
   - `hv_vm_create` succeeds and the GIC fails: drop the VM, then **free**
     the row (`gen` + 1, ring). A fatal GIC error is `Refused`, as today. A
     GIC `HV_NO_RESOURCES` goes to step 5 with the baseline **adjusted for
     this run's own free**: `B[R] := g + 1`. Other waiters see that free
     as a release, which it is. This run does not, so its own free cannot
     make it rerun without a wait.
   - No free row: all 128 rows are held, so step 5 finds a holder or a
     reclaim. Go to step 5 without calling the hypervisor or abandoning.
5. **`HV_NO_RESOURCES`:** free the permit (permit word only), and, if the
   row is still claimed, **abandon** it (ring; `gen` unchanged). Then
   classify against a fresh snapshot `V`, read as a ticket:
   `ticket = vm_source.observe(&B)` reads the doorbell, then the rows.
   1. **Release check.** If any row's generation in `V` differs from `B`,
      a Carrick VM was released since the baseline. Rerun from step 3.
   2. **Verify every `Held` row in `V`** by register, then verify. Reclaim
      each dead owner's row (a generation move, and a ring), then rerun
      from step 3.
   3. **Some live `Held` row:** a Carrick holder exists, or another run is
      mid-probe. Its next transition rings the doorbell, or its exit fires
      the watcher. The result is `Contended(ticket)`, keeping `B`.
   4. **No `Held` row, and every generation equals `B`:** the result is
      `Refused(InvariantKind { domain: "carrier-admission", code: HOST_CAPACITY_FOREIGN })`,
      before any guest instruction, with a USDT count.
6. **Park** (2.8.3), then act on the wake. Both cases compare against `B`,
   **the baseline from before the last hypervisor probe**, never a later
   ticket:
   - `Released` (some generation differs from `B`): rerun from step 3.
   - `HoldersChanged` (every generation equals `B`; only claims and
     abandons happened): rerun step 5's classification with a new
     `observe(&B)`. There is no new hypervisor call.

   Keeping `B` closes the round-3 lost wake. A release can land after a
   `HoldersChanged` wake and before the new ticket. A fresh baseline would
   absorb it, and the waiter would park behind the remaining holders with
   the capacity already free. With `B` kept, step 5.1 sees it and reruns.

   A `HoldersChanged` wake never re-probes, so abandons cannot make two
   waiters wake each other forever.

**Why the verdict is sound.** Claim: if step 5.4 returns
`HOST_CAPACITY_FOREIGN`, no Carrick VM existed at any instant of this
run's probe.
- Suppose a Carrick process X had a VM at instant *t* during the probe. X
  claimed a row R before its `hv_vm_create`, so R was `Held{X, ·, g'}` at
  *t*.
- R leaves `Held{X}` only by a free or a reclaim, which both make the
  generation `g' + 1`. It never leaves by an abandon, because an abandon
  follows only a failed `hv_vm_create`, and X's succeeded. A later GIC
  failure is a free (2.8.1's `CreatedRow`).
- The one adjusted baseline entry is this run's own row, after its own
  GIC free (step 4). That free is this run's VM, not another run's.
- If R is still held in `V`, step 5.3 applies, not 5.4.
- Otherwise R was freed after *t*, so its generation in `V` is past `g'`.
  `B` was read before the probe, so before *t*, and a claim does not move
  `gen`. So R's generation in `B` is at most `g'`, and step 5.1 applies,
  not 5.4.
- So 5.4 is reached only when no Carrick VM overlapped the probe, up to the
  wrap limit in 2.8.1. Capacity was full because of non-Carrick users.

**The ruling's rule 3, and the one refinement.** The ruling says "no row
held at either snapshot, and the epoch didn't move". Step 5.4 checks that at
the verdict snapshot `V`. At the baseline `B`, it does not refuse on a row
that was held then and is now `Free` with the same generation. That row's
claim was abandoned, so it never held a VM, and the proof above covers it.
- *Why refine.* Under the literal rule, two runs that both hit foreign-full
  capacity can each see the other's in-flight claim in their baselines.
  Each then reruns its probe, and each probe's claim lands in the other's
  next baseline. That livelock needs only an unlucky schedule. W4 fails
  under the literal rule (its mutant (b)).
- *Alternative:* keep the literal rule and give up W4's "one probe each".
  The refinement is one comparison in the classifier, so it is a reversible
  choice, flagged in "For the director".

**No wake is lost.** Every row transition is one CAS, followed by a ring.
For a parked waiter W, with a ticket that read doorbell value `w` and then
rows `V`:

| A transition T on row R by process P | W's park returns because |
|---|---|
| T is visible in `V` (T came before W read R) | nothing is needed: step 5 already acted on it |
| T came after W read R, and P rings | the ring follows T, which follows W's read of `w`, so the doorbell is no longer `w` |
| T is a free or an abandon after W read R, and P dies before ringing | R was `Held{P}` in `V`, so P is in W's watch set. P's exit fires the watcher, which **always** rings, whether or not its own reclaim CAS won (2.8.3) |
| T is a reclaim by a third process C, after W read R, and C dies before ringing | R's dead owner is in W's watch set. Its watch is already fired or `AlreadyGone`, so the watcher reclaims (its CAS loses) and rings |
| T is a claim by a new process X, after W read R, and X dies before ringing | not covered, and it does not need to be: W has no ring to miss for capacity it was not promised. Below. |

- The last row is the one residual. W was not waiting on X. X's
  capacity, if its create succeeded, returns to the host at X's death,
  like any non-Carrick release. W boots at the next Carrick event, and the
  next classifier to see X's row reclaims it.
- There is no deadline, no sleep and no retry budget.
- Every wake is a distinct real ledger transition, so there is no polling.
- A wake with no release never re-enters the hypervisor.
- Every ring wakes every parked waiter, so they all reclassify. That
  wake-up is bounded by the number of transitions, and is counted by the
  USDT event `carrier-admission-reclassify`.

**What a waiter can still miss, stated plainly.** A non-Carrick release is
not an edge. A run that is parked behind a live Carrick holder may miss
capacity freed by a foreign process. It boots at the next Carrick event:
any free, claim, abandon, or holder exit. That wait is bounded by the
Carrick holders' lives, not by the foreign process.

The wait ends only when a Carrick holder destroys its VM or exits. **That
is not guaranteed.**
- A long-lived owner, such as a daemon, holds the capacity for as long as
  it lives. Waiting is then the correct "not now", but it can be long.
- Runs joined by a host pipe can form a cross-run wait cycle: the holder
  blocks on output from the parked run. That is a true deadlock. Today it
  ends with the 10 s failure.

The parked run publishes a USDT `carrier-admission-parked` event with the
holder set, so `carrick trace` can name the holder. Whether a cross-run
cycle needs a typed verdict is still open for the director.

#### 2.8.3 The exit watcher: cancellable, with a fixed shutdown order

The waiter must wake on two kinds of edge. A host futex word cannot be
multiplexed with a process-exit event in one host wait, so a park uses two
threads.

| Edge | Who waits on it | Host primitive |
|---|---|---|
| A row transition (claim, abandon, free, reclaim) | the waiter thread | `shared_word::wait` on `doorbell` |
| A holder's exit, where nothing else would free its rows | a scoped watcher thread | one `ExitWatchSet` |

**`ExitWatchSet`** is a new neutral type in `carrick-host::host_proc`. It
owns one host wait set and a cancel event:

| Host | Exit watch (register, then verify) | Cancel event |
|---|---|---|
| Darwin, FreeBSD | `EVFILT_PROC`/`NOTE_EXIT` on one kqueue (`carrick-host-bsd/src/kqueue.rs` `proc_exit`; `dispatch/sysv.rs:6549` registers the same watch and then checks the parent pid, which is the shape followed here), then compare the live `p_uniqueid` with `ident` | `EVFILT_USER` registered with `EV_CLEAR` off, fired with `NOTE_TRIGGER` (`kqueue.rs` `user`) |
| Linux | `pidfd_open` (`carrick_portable::process_exit_fd`, `carrick-portable/src/lib.rs:2086`), then compare the pidfd's pidfs inode with `ident`; the pidfd pins the pid, so the check is race-free | an `eventfd`, polled with the pidfds in one `poll` |

The cancel is level-triggered on both hosts: once fired it stays ready.
A cancel fired before the watcher first enters its wait is therefore still
seen.

**Typed states.** `WatchArm` is the result of registering one owner:
`Watching`, `AlreadyGone` (`ESRCH`, or an identity mismatch: reclaim at
once) or `Broken(errno)` (park returns `Err(InvariantKind)`). The watcher's
run ends in one `WatcherEnd`: `Cancelled`, or `ReclaimedExit { owner }`
after it has rung.

**The park, in order:**
1. **Build the set** on the waiter thread, from the ticket's `Held` rows,
   excluding this process, and increment the ledger's `parked`. Register,
   then verify, each owner. On any `AlreadyGone`, reclaim that owner's
   rows (each a CAS to `Free{g+1}`; a lost CAS is fine), ring, skip steps 2
   to 5, and go to step 6. The wake is then classified from the
   generations at step 7: `Released` when a reclaim or free moved one,
   `HoldersChanged` when the dead owner had abandoned first, which only
   reclassifies.
2. **Spawn the watcher** in a `std::thread::scope`. It borrows the set; it
   owns nothing. It loops on one host wait over {the exit watches, the
   cancel}:
   - **Exit of owner `o`:** reclaim `o`'s rows from the ticket (each a CAS
     to `Free{g+1}`), then **ring, whether or not any CAS won**, and end as
     `ReclaimedExit`. A lost CAS means `o` or someone else already freed
     the row, and may have died before ringing.
   - **Cancel:** end as `Cancelled`.

   The watcher blocks **only** inside that host wait. Its other steps are a
   compare-exchange, an atomic increment and a wake syscall, none of which
   block.
3. **The waiter waits:** `shared_word::wait(&doorbell, ticket.doorbell, 0)`,
   looping only while the word equals the ticket's value.
4. **The waiter cancels.** It fires the cancel event after every return
   from step 3, whatever woke it, including the watcher's own ring.
5. **The waiter joins** the watcher. After step 4, the watcher is either
   finished or will see the cancel on its next host wait. So the join waits
   for at most one nonblocking loop body, and **never for a holder's exit**.
6. **Drop the set** after the join, and decrement `parked`: close the
   kqueue or the pidfds and the eventfd. That deregisters every exit watch.
   The set outlives the watcher because the scope ends first.
7. **Classify the wake** from one fresh read of the rows: `Released` if any
   generation differs from `B`, otherwise `HoldersChanged` (2.8.2, step 6).

**The round-2 hang, replayed.** Holder H is alive and holds the only
Carrick row. Waiter W parks. H calls `hv_vm_destroy`, frees its row (one
CAS: `gen` + 1), rings, and keeps running.
- W returns from step 3, fires the cancel (step 4), and joins (step 5). The
  watcher was blocked in `kevent` or `poll`, sees the cancel, and returns
  `Cancelled`.
- W classifies `Released` and reruns its probe. H's exit is never awaited.

**A waiter that dies while parked** holds no permit and no row (step 2 of
2.8.2). Its watcher dies with it, and the kernel closes its kqueue or its
pidfds. The only thing left behind is the diagnostic `parked` count, which
stays one too high. No decision reads it. The witnesses kill no waiter, so
their reads of it are exact.

#### 2.8.4 Other backends

KVM, the soft CPUs, bhyve and NVMM have no cross-process hypervisor budget.
KVM's per-VM vCPU maximum is a static cap, `per_vm_vcpu_max`.
`CarrierBackend::shared_budget()` returns `None` for them, and their
`create_*` never return `Contended`.

The host ledger, its row-word codec, the transitions, the classification
and the operation all move from `vcpu_admission.rs` (macOS-only today) into
`carrick-hal::carrier::admission`. The per-OS exit watch, its cancel and
the per-boot serial read are in `carrick-host::host_proc`, and the ledger
directory helpers are in `carrick-host::rendezvous`. All of that builds and
is tested on Linux. Only HVF reports `Some`, and only HVF maps
`HV_NO_RESOURCES` to step 5.

#### 2.8.5 Witnesses

**Component witnesses (hosted Linux, every PR).** These run the neutral
operation in real, separate processes, over a real ledger file under a temp
base (the moved override variable), with real `futex`, `pidfd`, pidfs and
`eventfd`.
- A probe closure stands in for `hv_vm_create`. It returns
  `HV_NO_RESOURCES` while a test-controlled count says capacity is full.
- These are component witnesses of the neutral operation. They are **not**
  production-entry claims, and they are not counted as HVF evidence.
- "Parked" is observed from outside, read-only. The harness reads the
  ledger's `parked` count, which the production park itself maintains
  (2.8.3). No hook redirects execution.
- Where an interleaving must land inside a window, either the probe
  closure (the stand-in for the hypervisor) blocks on a harness pipe, or a
  batch `gdb` breakpoint stops the process at a named function's return.
  Nothing in the neutral operation is redirected.

**The two round-3 P0s, as interleavings.** Each round-3 failure needed a
reader to observe a row word that round 4 cannot produce. The witnesses
drive the same schedules against the new protocol.

*W-crash.* Round 3's failing trace, and the round-4 states at each step:

| Step | Round 3 (three words) | Round 4 (one word) |
|---|---|---|
| claimer C computes its identity | — | `ident` is read at ledger open, before any CAS: row R is `Free{g}` |
| C takes the row | `owner = Claiming(C, g)`; `start` still old | one CAS: R is `Held{C, ident_C, g}` |
| C is SIGKILLed before its next store | R is `Claiming` with no published `start` | R is `Held{C, ident_C, g}`: complete, because there is no next store |
| C's pid is reused by an unrelated long-lived process S | the reader cannot tell S from C, and parks behind S | the reader registers S, reads `ident_S ≠ ident_C`, and reclaims R to `Free{g+1}` |
| the waiter | parked until S exits, possibly forever | `Released`: reruns its probe |

The round-3 observation "claimed, identity not yet published" has no
encoding in the row word. A CAS writes the pid and the identity together,
or writes nothing.

*W-race.* Round 3's failing trace, and round 4's:

| Step | Round 3 | Round 4 |
|---|---|---|
| classifier K reads its baseline | `released = r` | R's `gen = g` in `B` |
| holder H's VM blocks K's probe | `HV_NO_RESOURCES` | `HV_NO_RESOURCES` |
| H frees R | `owner` cleared; `released` still `r` | one CAS: R is `Free{g+1}` |
| H is stopped (or dies) before its next step | K sees no row and `released == r`: wrong `HOST_CAPACITY_FOREIGN` | there is no next step to count anything. K sees `gen = g+1 ≠ g`: rerun |

The round-3 observation "row free, release not yet counted" has no encoding
either. The count is the row's own generation, moved by the free's CAS.

| Witness | Setup | Pass | Mutant that must turn it red |
|---|---|---|---|
| **W-crash: a claimer dies, and its pid is reused** | Inside an unprivileged user and pid namespace (`unshare -Urp`), so that `clone3`'s `set_tid` can choose a pid. **Count model:** foreign users fill capacity to one below full; a probe closure that returns `Ok` takes one unit, and the harness returns that unit when the taker dies (the host fact S3c qualifies). Claimer C is stopped by a batch `gdb` breakpoint, then SIGKILLed. Cases: (a) stopped before the claim CAS; (b) after the CAS, before the ring, so C holds no unit; (c) inside the probe closure after it returned `Ok`, so C holds the last unit; (d) as (c), but W has already probed, classified C as a live holder, and parked. In (b) to (d), the harness then starts an unrelated long-lived process S on C's pid with `set_tid`, and only then lets W proceed. | (a) The ledger is unchanged. (b) W reclaims R to `Free{g+1}`, reruns, and ends `HOST_CAPACITY_FOREIGN` after exactly two probe calls: correct, since C never held a unit. (c) W reclaims, reruns, and boots on its second probe. (d) W's watcher fires on C's exit, reclaims, rings; W wakes `Released`, reruns and boots. In every case W never parks behind S, and S is still alive at the end. | (i) Split the claim into two stores, pid first, then `ident` (round 3's shape), with the breakpoint between them in (b): W parks behind S. (ii) Identity from `/proc` `starttime` instead of the pidfs inode: S, started in the same tick, matches, and W parks behind S in (b) to (d). (iii) Reclaim to `Free{g}` (a reclaim that does not count): in (d), W wakes `HoldersChanged`, reclassifies without probing, and returns `HOST_CAPACITY_FOREIGN` with C's unit free. |
| **W-race: a pause between free and count** | Holder H holds the only row. W's probe closure returns `HV_NO_RESOURCES` and then blocks on a harness pipe. The harness stops H with a batch `gdb` breakpoint at the free CAS's return, before the ring, then releases W. Second case: SIGKILL H at that breakpoint instead. | W reruns from step 3 and boots. It never returns `HOST_CAPACITY_FOREIGN`. In the second case W also never parks: it reads `gen` moved at step 5.1. | (i) The free clears the row to `Free{g}`, and a separate ledger counter is incremented after the breakpoint (round 3's shape): W returns `HOST_CAPACITY_FOREIGN`. (ii) The watcher rings only when its own CAS wins: in a third case where W is already parked behind H before H's free, W stays parked after H dies. |
| **W1: live holder destroys while the waiter is parked** | Holder H, a separate process, holds a row. W probes, gets `HV_NO_RESOURCES`, and parks. H then frees its row as a destroy would, and stays alive, blocked on a pipe the harness holds. | W returns from `park` with `Released`, its watcher ends `Cancelled`, W's join completes, and W reruns its probe exactly once, **all while H is still alive** (H's pidfd is not readable when W finishes). | (a) Join without firing the cancel: W does not finish while H lives. (b) The free does not ring: W stays parked. |
| **W2: holder SIGKILLed** | As W1, but the harness SIGKILLs H. | The watcher reclaims H's row to `Free{g+1}`, rings, and ends `ReclaimedExit`. W reruns once. | The watcher reclaims without ringing: W stays parked. |
| **W3: cross-run holder** | H and W each create their **own per-run arena** (distinct run tokens) and share only the host ledger. | W classifies `Contended`, never `HOST_CAPACITY_FOREIGN`, and boots after H's free. | Back the ledger with the per-run arena, as round 2 did: W returns `HOST_CAPACITY_FOREIGN`. |
| **W4: two mid-probe waiters** | A and B, with no other held row, and capacity foreign-full. B starts first; its probe closure signals the harness, so B's row is `Held`, and blocks. Only then does the harness start A, so B's claim is in A's baseline. A's closure returns `HV_NO_RESOURCES`; then B's does. | Both end `HOST_CAPACITY_FOREIGN`. Each makes exactly one probe call. | (a) Abandon moves `gen`: B's abandon makes A re-probe, so A's probe count exceeds 1. (b) The literal rule 3 (refuse the verdict on any row held in `B`): A re-probes. |
| **W5: holder appears after the snapshot** | W parks behind H1. H2 claims a row and holds it, then is SIGKILLed. | H2's claim wakes W as `HoldersChanged` with no probe call. W re-arms with H2 in the set; H2's death wakes it as `Released`, and it reruns once. | The claim does not ring: H2's death is never watched, and W stays parked. |
| **W6: stale ledger and reused pid** | A file with another boot session holding a row for a live pid; separately, a row whose pid is live but whose `ident` differs from that process's pidfs inode. | The ledger is reset on open, and the reused-pid row is reclaimed at classification. W boots. | (a) Skip the boot-session check: the old row keeps W parked. (b) Liveness by `kill(pid, 0)` only: the reused-pid row keeps W parked. |
| **W7: the holder leaves between probe and verdict** | H is the sole holder. W's probe closure returns `HV_NO_RESOURCES`, then blocks on a harness pipe. The harness has H free its row (and, in a second case, SIGKILLs H), then releases W. | W reruns from step 3 and boots. It never returns `HOST_CAPACITY_FOREIGN`. | Drop step 5.1's generation check: W returns `HOST_CAPACITY_FOREIGN` with capacity free. |
| **W8: a release between a `HoldersChanged` wake and the new ticket** | W parks behind H1. H2 claims a row. The harness stops W with a batch `gdb` breakpoint on W's second `observe` call. While W is stopped there, H1 frees its row. Then the harness continues W. There is no hook in the product. | W sees a generation past `B` and reruns its probe once. | Pass a fresh baseline to each `observe` instead of `B`: W parks behind H2. |
| **W9: racing claimers** | Two processes claim the same free row from a barrier, for 10,000 rounds; each frees what it won. | Every `Held` word ever read carries its winner's pid and `ident` together, and no live holder is ever reclaimed. | Claim as two stores (pid, then `ident`): a reader sees a pid with the other process's identity, or none, and reclaims a live holder. |
| **W10: the VM is created, then its GIC fails** | The probe closure is split like production: a VM step, then a GIC step. Capacity is one below full. X's VM step returns `Ok` (taking the last unit), and its GIC step blocks on a harness pipe. W takes its baseline, claims, and its VM step returns `HV_NO_RESOURCES`. The harness then makes X's GIC step return `HV_NO_RESOURCES`, and releases W. | X drops its VM (returning the unit) and frees its row to `Free{g+1}`. W sees R's generation moved and reruns: it boots, and never returns `HOST_CAPACITY_FOREIGN`. X classifies against its adjusted baseline. It makes exactly one probe call, then parks behind W's live row (`Contended`); it probes again only after W's harness-driven exit wakes it. | (a) The GIC failure abandons (`Free{g}`), as `trap.rs:1173–1186`'s drop would map today: W returns `HOST_CAPACITY_FOREIGN` with a unit free. (b) X does not adjust its baseline for its own free: X re-probes. |

The harness's own bound on each witness is a test failure bound. It is not
part of the product.

**Production entry (HVF, carrick-m4).** This runs through the director's
pass until HVF CI returns.
- Real `carrick` runs, each with its own `CARRICK_RUN_ID` and therefore its
  own arena, fill Hypervisor.framework to `HV_NO_RESOURCES`, as the 127-VM
  residency evidence did.
- A further run parks. `carrick trace` shows one `Contended` and no 25 ms
  retries.
- **A live holder destroys its VM.** A bounded `dtrace -w` session runs
  `stop()` on one holder's `carrier-vm-released` probe. That is a new USDT
  event, added in S3c with `carrier-admission-parked`. It fires after the
  free's CAS and its ring; today's `vm-destroy-end` phase fires before
  that. The holder has then destroyed its VM and freed its row, and it
  stays alive and stopped.
  The parked run must boot while the holder is stopped. The holder is
  resumed afterwards. This uses a real debugger, not a hook in the product.
- In further runs, one holder exits normally and one is SIGKILLed. Each
  time the parked run boots.
- Mutants (a) to (c) must each leave the run parked until the harness
  bound:
  - (a) Take the baseline after the probe. The witness stops the *waiter*
    with `dtrace` `stop()` on its probe's return, releases a holder, then
    resumes the waiter. A late baseline absorbs that release.
  - (b) Free the row at cooperative release.
  - (c) Join the watcher before firing the cancel. In (c), the run parks
    only until the stopped holder is killed.

**The limit.** `HV_NO_RESOURCES` exists only on HVF, so the
production-entry witness exists only on HVF. That is a backend mechanic,
not a missing witness for a neutral claim. Every neutral claim in 2.8,
including both round-3 P0s, has a hosted component witness above.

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
- **One VM per process and `HV_NO_RESOURCES`.** The per-run permit table
  and the new per-user host ledger become 2.8's neutral release sources.
  Only the `HV_NO_RESOURCES` → `Contended` mapping stays in HVF. The timed
  retry is deleted. A capacity holder with no live Carrick row in the
  user's ledger is a typed refusal (ruled in round 2).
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

Round-2 rulings, recorded: the foreign holder fails fast; the `unsafe`
constructor plus the `CarrierCapabilityMint` family is accepted; the arena
layout change is accepted; P2a, `RingScheduled` and the K2 rows are
settled. Round 3 changes one ruled item and raises new ones.

**Round 3, needing a ruling (2.8, hard to undo):**

1. **A new host-wide file, per user.** `<home>/Library/Caches/carrick/hvf-vm-ledger.v1`
   (`<home>/.cache/carrick/` off Darwin), where `<home>` comes from the
   passwd database. It is a cross-process, cross-run layout. Every Carrick
   build that runs on one machine at the same time must agree on it, so a
   layout change means a new file name. *Alternative:* a launchd or system
   daemon that owns the capacity count. That adds a privileged component
   and a new failure mode (the daemon itself), so it is rejected here.
2. **The trust boundary is the uid.** Another user's Carrick runs, and a
   `sudo carrick run`, are invisible to this user's ledger and count as
   foreign. When they hold the last capacity, this run fails fast with
   `HOST_CAPACITY_FOREIGN` instead of waiting. *Alternative:* a
   world-readable directory of per-uid ledgers, each mapped read-only by
   the others. That needs a second waiter thread per foreign uid, because
   one futex wait covers one word. It also needs a further host fact on
   Darwin: a `SHARED` wait on a read-only mapping. Recommended: keep the uid
   boundary, and revisit only on evidence of multi-user HVF hosts.
3. **The round-2 arena change is revised.** `vm_slots` leaves the arena
   (`ARENA_VERSION` 8). The permit section gains only its `wake_word`
   (`PERMIT_VERSION` 2). Round 4: `owner_start` and `Exiting` are
   dropped, not moved; the host ledger's row word carries the identity
   (`hvf-vm-ledger.v2`). The guest ABI does not change.
4. **vCPU `HV_NO_RESOURCES` becomes a typed refusal** (`VCPU_CAPACITY_AFTER_VM`).
   Today it is retried. The measured evidence says it cannot happen below
   the per-VM maximum once the VM exists, and S3c's probe must confirm
   that. *Alternative:* roll back the VM and wait as a VM waiter. That is
   kept in reserve, because it has its own livelock question.
5. **Still open from round 2: a cross-run wait cycle.** A holder blocked on
   the parked run parks forever under the contract; today it fails after
   10 s. Does it need a typed verdict, and on what evidence, given that no
   timeout is allowed? Round 3 adds a related, narrower limit: a parked run
   does not see a non-Carrick release while a Carrick holder lives (2.8.2).

**Round 4, needing a ruling (2.8):**

6. **The foreign verdict refines rule 3 at the baseline.** A row held in
   the pre-probe baseline and now `Free` with the same generation was an
   abandoned claim that never held a VM, so it does not block
   `HOST_CAPACITY_FOREIGN`. The literal rule can livelock two runs that
   both hit foreign-full capacity (2.8.2). *Alternative:* the literal rule,
   accepting extra probes. Reversible: one comparison in the classifier.
7. **The row-word layout** (`pid:22 | ident:18 | gen:24`) is a cross-run
   file layout, so it is hard to undo once built. A change means a new file
   name. `ident` needs a per-boot process serial. On Linux that is pidfs
   (6.9 and later), and only the hosted witnesses use Linux.

## Backends reached

This note changes no code. The design reaches HVF, KVM x86 CPL0, soft AArch64
and soft x86; KVM ARM, bhyve and NVMM follow as `seam`s in S8 because no
production entry selects them today (`page_profile.rs:20`).
