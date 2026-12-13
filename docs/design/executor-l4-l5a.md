# Executor L4 and L5a: the stop envelope, one service dispatcher, park, and reserved-signal delivery on resume

Status: **design only**, no production code. Part of #3980 (L4) and the
L5a layer of program #3948. It implements design v2 (#3948 comment
7647384054) §B and the §C L4 and L5a sections against L1's interface
(PR #3959, `work/3951-forward-lowering` at `ababd53e54`), so both layers
are planned after the ARM and x86 sub-stacks join.

Carrick is experimental. Coverage is partial (`SupportLevel::BringUp`)
and there has been no adversarial security review. The proposed
implementation still needs runtime evidence.

**Clean room.** Everything here comes from this repository, the Linux man
pages (`signal(7)`, `sigaction(2)`, `ppoll(2)`, `pselect(2)`) and the documented Docker
oracle criteria. No GPL, LGPL or other copyleft source was read. Briefs
cut from this document must repeat that.

**What binds this document.**
- Design v2 §B.1 (three machines, one scheduler authority), §B.2 (trait
  boundary) and §B.3 (code placement), unchanged except where §2 says so.
- The director's L1 scope ruling on #3959. Wake-before-park, wake versus
  fatal cancellation, and a kick between arm and probe moved to L4.
  Exec-predecessor replay moved to L5a. Idle root exit moved to #3958.
- #3980's delete-at-L4 list: `seat::RingLeaderHome` (#3965, recorded in
  #3948 comment 7657613665), and the physical custody lock held across
  the stdout writer in `ProductionCpuLease::capture_forward` (#3884).
  #3980 assigns both loaded and idle native Fault seat release to L4c;
  L3a closed without a production change.
- x86 L3b (#4008) is binding below L4c: its stopped-seat idle issuer,
  refused `Unexposed`, and physical phase-carrying
  `OwedKick(OwedKick)` re-entry are retained.

## 0. Decisions in one place

| # | Decision | Scope |
|---|---|---|
| D1 | L4 lands as four stacked PRs: settlement, CPL0 receipt/locks, dispatch/ticket/idle fault, ring exit | The slices retire their originals in order (§4). |
| D2 | The neutral operation machine owns settlement. Its adapters use the existing release, continuation and zone gates | Q1/Q2, §2.4. |
| D3 | Move the stopped crossing frame into its linear receipt and the wait ticket into its neutral holder | Issuance, handoff and discharge are distinct (§2). |
| D4 | Split capture and prepare from host sink execution | Both custody and dispatcher guards leave initial and resumed host I/O (Q6). |
| D5 | The trace selects L5a's viable signal path | Native pending remains native. An ingress ABI requires evidence and a new decision (§5). |
| D6 | Project MaintenanceRoot after the ring's authenticated exit release | The existing ring release precedes the host stop (§4.4). |
| D7 | Move and seal one retained-service holder in HAL | L4c deletes the ARM and CPL0 holders, with typed payloads and ported tests (Q9). |
| D8 | Inherit L3b’s sole idle proof issuer | L4c projects `IdleProofSource` through the envelope and preserves physical `OwedKick(OwedKick)` re-entry with phase progress before host queue access (§2.1, §4.3). |

## 1. Existing-mechanism inventory

Read at L1's head `ababd53e54` (PR #3959, branch
`work/3951-forward-lowering`). That head is L1 on top of `main`
`5cb5df79f`. Since then, `main` has moved to `c597b51e8`, which adds the
L0 executor census (§1.5) and the soft-CPU census. Among those 26 commits,
only two touch inventoried files, and only above the rows: one line in
`carrick-softcpu-aarch64/src/dispatch.rs` (P13) and 28 lines in
`carrick-vmm-soft/src/backend.rs` (C19, and P13's `:303–326`). Every
`path:line` below is still read at `ababd53e54`.
Rows marked **P** cite #3965 at `4f060f02b854c095fc85b38a030682eae06dd044`, which stacks on L1.
Idle-proof rows cite #4008 at `57c7296dba5a42496ccbc22aa259adf2ca5dd2f2`
(draft; refresh both heads when those slices land).
Paths are under `crates/`; `R` is `carrick-runtime/src/vcpu_loop`. Line
references describe the reviewed mechanisms and are refreshed at the join.

Each row ends in one verdict: **kept** (it is the shared path), **moved**
(into the named shared type; the original is deleted in the same PR),
**deleted** (named layer), or **mechanics** (stays below `IsaLeaf`).

### 1.0 Top-level run loops

| Backend | Loop | Path to the stop |
|---|---|---|
| shared pool worker | `R/executor.rs:430` `run_executor_loop` (worker `:81`) | `run_until_boundary` `:744`; `ExecutorExit` match `:1534–1621`; idle `next_runnable` `:1801` |
| KVM x86 and soft x86 (CPL0) | `carrick-runtime/src/prepare.rs:1085` → `:904` → `:939` | `CarrierExecutor::run_loaded_lane` `R/executor/carrier.rs:906–989`; L3b `run_idle_lane` `:1064–1091` issues through `SettledIdleSlot::admit_source` |
| soft A64 (pool, production) | `R/executor/carrier/soft_a64.rs:2953` `run_soft_a64_root` → `:3177` | same `CarrierExecutor` |
| soft A64 (`run_single_process`, tests only) | `carrick-softcpu-aarch64-host/src/runner.rs:2369` | `SoftRootLane::service_stop` `:2623–2860` (retired by L9a) |
| HVF (persistent) | `R/wait_wake.rs:817`, from `R/binding.rs:7232` | `R/executor/backend.rs:1579` `run_until_boundary`, `:2099` `wait_in_guest` |
| HVF threaded launcher | `carrick-runtime/src/runtime.rs:2183` → `carrick-runtime/src/threaded_loop.rs:223` | Calls `launch_persistent_hvpatch_job` at `:517`; same persistent lane. `VcpuLoopLaunch::Direct` at `R/binding.rs:6599–6623` returns the launch result; the non-HVF and preparation branches are configuration/launch failures (`:6986–7021,7061–7066`). L7b owns retirement of the persistent twin. |
| KVM ARM thin | `carrick-vmm-kvm/src/run_elf.rs:37` | own `match frame.x8` `:42–100` |
| KVM x86, bhyve, NVMM thin | `run_elf_x86.rs:19`, `carrick-vmm-bhyve/src/run_elf.rs:45`, `carrick-vmm-nvmm/src/run_elf.rs:34` | shared `carrick-x86/src/bringup_fns.rs:623` `run_elf_service_loop` |

L4 and L5a reach the CPL0 and soft A64 rows. HVF joins at L7b; the thin
loops are L9a/L9b's (v2 §C).

### 1.1 The stop envelope today

| Row | Mechanism | path:line | Backends | Twin | L4 verdict |
|---|---|---|---|---|---|
| C1 | `CarrierRunExit::from_raw`: `VcpuExit` → `SyscallTrap`/`Halt`/`Kick`/`FaultDoorbellWord`/`FaultException`/`PhysicalDoorbell` | `carrick-x86-cpl0-host/src/carrier_cpu.rs:251–286`; loaded `run_loaded` `:912`, idle `run_idle_peer` `:682` | KVM x86, soft x86 | thin `carrick-vmm-kvm/src/kvm_x86_engine.rs:1282–1333` (L9b's) | **Moved** into `Cpl0Leaf::decode` (mechanics: the port split stays ISA code) |
| C2 | `StoppedTaskExit {state, exit}` | `carrier_cpu.rs:242` | KVM x86, soft x86 | `SoftA64Stop` | **Moved**: becomes `StopEnvelope<Cpl0Leaf>` |
| C3 | Idle doorbell, raw `match *port` (owner grant, fork stock, exec, child retire, space retired, run failure, root exit, native service, work) | `cpl0_boot.rs:6775–7038`, match `:6812–6902`; `idle_peer_host_files` `:7014–7017` | KVM x86, soft x86 | C4 | **Moved**: one `NeutralOp` decode; metric kept on the `IdlePeer` venue |
| C4 | Loaded doorbell, typed `production_port` | `cpl0_boot.rs:7304–7528`, match `:7340–7425`; `ProductionPort` `:7594–7619` | KVM x86, soft x86 | C3 | **Moved** (same decoder as C3; C3's raw match is deleted) |
| C5 | Runtime doorbell service, loaded and idle | `R/executor/cpl0.rs:1144–1176` and `:1244–1285` | KVM x86, soft x86 | each other | **Deleted**: one dispatcher arm for `ExecutionStop::Op` |
| C6 | `Cpl0ExitService::service_loaded_stop` / `service_idle_stop` | `R/executor/cpl0.rs:1122–1238`, `:1240–1315`; impl `:986` | KVM x86, soft x86 | C10 | **Deleted** with `IsaExitService` |
| C7 | `service_syscall_trap` → `capture_forward` → `settle_dispatched` → `lower_forwarded_outcome` (inline settle `:736–760`) | `R/executor/cpl0.rs:448–774` | KVM x86, soft x86 | soft A64 `settle_immediate` `soft_a64.rs:2196–2216` | **Kept** (L1's lowering); the crossing becomes a `CrossingReceipt` |
| C8 | `SoftA64Stop {next, exit: SoftZoneExit, service}`, `SoftA64IdleStop` | `soft_a64.rs:85`, `:94`; `SoftZoneExit` `carrick-softcpu-aarch64-host/src/runner.rs:317–333` | soft A64 | `runner.rs:2448` `SoftStopped` | **Moved**: `StopEnvelope<SoftA64Leaf>` |
| C9 | Soft seat run: zone `run_guest` → `settle_exit_for_stop` → service ticket taken | `soft_a64.rs:385–420` (ticket `:414`), idle `:468–497` (`:488`); `runner.rs:493–534`, `:1682–1699` | soft A64 | `runner.rs:2464` `enter_soft_root` | **Moved** into `SoftA64Leaf::decode`; ticket lands in `pending` |
| C10 | `SoftA64ExitService::service_loaded_stop` / `service_idle_stop` | `soft_a64.rs:2676–2766`, `:2768–2891`; impl `:2484` | soft A64 | `runner.rs:2623–2860`; HVF `R/binding.rs:5387–5530` | **Deleted** with `IsaExitService` |
| C11 | `IsaExitService` trait, `LoadedStop`, `IdleStop` | `R/executor/carrier.rs:274` (`:334`, `:346`), `:228`, `:235`; callers `:929–1095`; test impls `carrier/tests.rs:430`, `:1876` | CPL0, soft A64 | HVF `PersistentExecutor` | **Deleted** at L4c; tests move to the dispatcher |
| C12 | `IdleStop` → `GuestIdleExit` remap; duplicated `GuestIdleExit` match | `R/executor/carrier.rs:1005–1012`; L3b `R/executor.rs:1883,1971,1981–2011` | all pool backends | each other | **Moved** into the envelope’s idle projection and one match; preserve L3b physical `OwedKick(OwedKick)` re-entry and zone fatal arm |
| C13 | `CarrierSeat`, `IsaTaskBinding`, `Lane` | `R/executor/carrier.rs:100`, `:189`, `:705` | CPL0, soft A64 | — | **Kept**; `CarrierSeat::Stopped` becomes `StopEnvelope<I>` |
| C14 | `CarrierCpu`, `ArmedKick::run`, `VcpuExit` | `carrick-hal/src/carrier.rs:469`, `:400–454`; `carrick-hal/src/hypervisor.rs:42` | all carrier seats | `Aarch64Exit` `carrick-aarch64/src/vmm.rs:125`, `X86Exit` `carrick-x86/src/vmm.rs:144` | **Mechanics** |
| C15 | ARM exit lowering `run_to_next_syscall` | `carrick-aarch64/src/engine.rs:2567`, `:5198–5282` | HVF, KVM ARM, soft A64 | x86 `carrick-x86/src/engine.rs:1119` | **Mechanics** (already one per ISA) |
| C16 | HVF stop handler `poll_with_engine`, `route_outcome` | `R/binding.rs:4584`, `:5387–5530`, `:3596`; executor `R/executor/backend.rs:268`, `:1579–1620`, `:2099–2215` | HVF | C10 | **Deleted at L7b**, not here |
| C17 | Native-service ticket and host holders | `carrick-core-abi/src/service.rs:2166`; `carrick-aarch64/src/persistent.rs:434–724`; `carrick-x86-cpl0-host/src/cpl0_native_service.rs:24–57,284`; HVF `carrick-vmm-hvf/src/metadata_grant/native_service.rs:106` | all | three host wrappers | **Moved**: L4c merges the first two host holders in HAL with sealed payloads, retaining the existing ABI ticket. HVF joins at L7b. |
| C18 | Root fork-seed service | `cpl0_boot.rs:7198` | KVM x86, soft x86 | HVF `metadata_grant.rs:2388` | Kept on CPL0 as a `NeutralOp::ForkStock` arm; HVF twin is L6a/L7b's |
| C19 | Soft x86 exit mapping, written twice | `carrick-vmm-soft/src/backend.rs:155–192` and `carrier.rs:1071–1094` | soft x86 | each other | **Mechanics**; the duplicate is a `follow-up`, outside L4's fence |
| C20 | CPL0 forward token `ProductionForwardFrame` | `cpl0_boot.rs:6178–6190`; minted `:7050–7103`; consumed `complete_forward` `:7105–7160` | KVM x86, soft x86 | soft A64 ticket, HVF mailbox frame | **Moved** into `CrossingReceipt<Cpl0Leaf>` (§2.3) |
| C21 | Seal pattern | `carrick-aarch64/src/carrier_custody.rs:27–50`, `CarrierCustodyBrand` `:195–197`; `mod sealed` in `carrick-x86-cpl0-host/src/carrier_cpu.rs:90` and `carrick-hal/src/carrier.rs:20` | — | — | **Kept**: the receipt's `I::Seal` uses this pattern |

### 1.2 Parking, wake and cancellation

Path roots: `R` = `crates/carrick-runtime/src/vcpu_loop`. Lines at L1 head
`ababd53e54` unless marked P (#3965 head `4f060f02b854c095fc85b38a030682eae06dd044`) or P21 (#4008 head `57c7296dba5a42496ccbc22aa259adf2ca5dd2f2`).

| Row | Mechanism | path:line | Backends | L4 verdict |
|---|---|---|---|---|
| P1 | Linear release ticket, enrolment race and one re-probe | `carrick-sched-core/src/refusal.rs:29,77,108–193` | all through owners | **Kept** as owner-release subscription (§2.4). |
| P2 | OwnerWait samples cancellation on either side of dependency release | `R/owner_wait.rs:36–53` | HVF, soft A64 | **Moved** as the ReadyUnsettled settlement decision (§2.4); existing callers take the same decision. |
| P3 | Native fatal transfer on an owner-memory wait | `R/owner_wait.rs:67–77`; HVF `R/binding.rs:4438`, soft A64 `soft_a64.rs:1767` | HVF, soft A64 | **Kept** for that origin. Native forwarded CPL0 goes through its ingress and ring terminal owner (§5.2). |
| P4 | Typed owner-wait cancellation and query | `carrick-kernel/src/kernel/continuation/readiness.rs:1034,1040` | all | **Kept** with the origin-specific reason carried through settlement. |
| P5 | Synchronous owner-memory wait on both native Fault first-touch paths | `carrick-kernel/src/dispatch/carrier_loop.rs:626–736`; loaded `soft_a64.rs:1094` → `finish_fault_service` `:1124`; idle `:2844` → the same function; synchronous call `:1199` | soft A64 loaded and idle first touch | **Deleted at L4c for both callers**: prepare the same retained Fault operation using `BlockedContinuation::from_fault_owner_zone_park` (`carrick-kernel/src/kernel/continuation.rs:1934`); unrelated synchronous consumers are outside this deletion claim. |
| P6 | Retained forward storage | `R/executor/carrier/forward.rs:573–643,747`; callers `R/executor/cpl0.rs:728`, soft A64 | CPL0, soft A64 | **Kept**, with an exact one-winner take of the receipt (§2.2). |
| P7 | Retained forward resume | `forward.rs:789–873`; callers `cpl0.rs:1065/1080`, `soft_a64.rs:2570/2639` | CPL0, soft A64 | **Kept**, entered with settled admission and authenticated succession. |
| P8 | Continuation registration before settlement | `R/executor.rs:1543–1578` | all executor backends | **Kept** as Preparing publication before custody transfer. |
| P9 | HVF persistent continuation resume | `R/mod.rs:1556`; `R/binding.rs:5105–5113`, `:210–235` | HVF | Untouched by L4/L5a; deleted at L7b |
| P10 | Zone park and handback | `carrier_loop.rs:1027–1052` (`settle_zone_exit`); `R/zone.rs:929`, `:1113–1157`, `:1166`, `:1232`, `:1256`, `:1357`, `:1387`; soft A64 twins `carrick-softcpu-aarch64-host/src/runner.rs:498`, `:602`, `soft_a64.rs:1302`, `:1578` | HVF, soft A64; CPL0 after L3b/L3c | Kept as `ZoneVenue` (v2 §B.2); not an op-machine path: a zone-parked record is a ring object, not a host operation |
| P11 | Idle arm, probe, wait, disarm | L3b `R/executor.rs:1818–2011`: Linux x86 `settle_owed_guest_idle` at `:1981–2011` is called at `:1883` before host queue probe/load; x86 zone fatal `:1971` | all executor backends | **Kept**. W3 covers arm/probe and physical re-entry ordering at production entries; zone never accepts `OwedKick`. |
| P12 | `ArmedKick` arm CAS and `SeqCst` fence, `KickCustody` | `carrick-hal/src/carrier.rs:351`, `:400–454` | all `CarrierCpu` | Kept; W3 drives it |
| P13 | Kick mechanics per backend | HVF `carrick-vmm-hvf/src/vcpu_kick.rs:32–49` (1 ms re-kick `:657–692`); KVM `carrick-vmm-kvm/src/kvm_kicker.rs:35`, `carrier_cpu.rs:99–110`; CPL0 `carrick-x86-cpl0-host/src/carrier_cpu.rs:214–223`, `cpl0_boot.rs:12827`; soft x86 `carrick-vmm-soft/src/backend.rs:35–43`, `:303–326`; soft A64 `carrick-softcpu-aarch64/src/dispatch.rs:48–53`, `carrick-softcpu-aarch64-host/src/facade.rs:2207–2245`, `:3337–3356`; bhyve `carrick-vmm-bhyve/src/bhyve_kicker.rs:24–36`; NVMM `carrick-vmm-nvmm/src/nvmm_kicker.rs:29` | per backend | Mechanics: stay below `IsaLeaf`. The HVF re-kick is L7b's |
| P14 | Admission Busy versus custody and entry deferral | `carrick-x86-cpl0-host/src/{carrier_cpu.rs:930–938,cpl0_boot.rs:12841–12851}`; P: `R/executor/carrier.rs:116–123,1025–1030` | KVM x86, soft x86 | **Kept** as the two landed layers: L2c admission and #3965 entry-release consumer. L4 adds no third path. |
| P15 | `seat::RingLeaderHome` and the home-record fallback | P: `carrick-sched-core/src/seat.rs:217–240`; `carrick-el1-linux/src/lifecycle.rs:1379`, `:1392` (used `:909/:917`, `:925/:934`); `carrick-core/src/entry.rs:476–487`; `carrick-core/src/terminal.rs:1423/1441`; `carrick-personality-linux/src/lifecycle.rs:1933` | KVM x86, soft x86 | **Deleted at L4d** |
| P16 | Seat transition kernel and its two Loom models | `carrick-sched-core/src/seat.rs:160–194`; `seat/tests.rs:255`, `:333` | none yet (no production caller) | Extended (`seat/op.rs`); the first production caller arrives in L4a |
| P17 | Exact continuation readiness/cancellation | `carrick-kernel/src/kernel/continuation/wait_service.rs:604–641,721–747` | host forwards | **Kept**. Prepared can become Ready before enrolment. Cancel closes admission, removes subscriptions/event and drains. |
| P18 | Scheduler continuation transfer and re-park | `carrick-kernel/src/kernel/scheduler.rs:5104–5154,6695–6719`; `kernel/continuation.rs:418–426,2962–3005` | host forwards | **Kept**, with explicit same-operation grant to receipt custody. |
| P19 | Zone handback arbitration | `carrick-sched-core/src/lib.rs:8112–8198` | zone waits | **Kept**, proof includes cancellation intent and retained/parked custody. |
| P20 | Owed guest kick obligations | ARM `carrick-aarch64/src/owed_kick.rs:61–83,249–259`, soft `carrick-softcpu-aarch64-host/src/facade.rs:2484`, HVF `carrick-vmm-hvf/src/trap.rs:7812`; x86 L3b `carrick-x86-cpl0-host/src/cpl0_boot.rs:6809–6826` queues the guest vector on a switched record; `R/executor/backend.rs:930–970,1028–1063` issues `OwedKick(OwedKick)` with `IdleSettlementPhase`; physical `R/executor.rs:1883,1981–2011` retains the lease and checks progress, x86 zone fatal `:1971` | soft A64, HVF, KVM x86, soft x86 | **Kept**: ARM’s zone obligation and Linux x86’s physical retained-slot re-entry are distinct from the seat entry kick. W3 removes each physical re-entry/ARM route separately and rejects zone `OwedKick`. |
| P21 | L3b idle proof source and issuer | `R/executor/carrier.rs:1064–1091` `CarrierExecutor::run_idle_lane` (issuer); `R/executor/backend.rs:930–1063` `RetainedIdleSlot`, `IdleProofSource { Zone, Retained, Unexposed }`, `SettledIdleSlot::admit_source`, `OwedKick`/`IdleSettlementPhase`; `R/executor/cpl0.rs:92,935–938` retained physical zone | KVM x86, soft x86 (`Retained`); soft A64 (`Zone` only) | **Kept** as the sole stopped-seat idle proof path. `Unexposed` refuses; occupied retained physical slots issue `GuestIdleExit::OwedKick(OwedKick)`, never `Idle`; the token records SwitchedRecord or InstalledSpace phase. |

bhyve and NVMM have no park or resume path beyond the kick (P13): their
legacy `run_elf` engines do not use the executor. They are L9a/L9b's.

### 1.3 Resume-time signal delivery

| Row | Mechanism | path:line | Backends | L5a verdict |
|---|---|---|---|---|
| S1 | `route_resume_effects` refuses when a host reservation exists | `R/executor/carrier/forward.rs:804–811,877–892` | CPL0, soft A64 | **Conditional**: native-owner producer returns plain Signal. L5a traces actual reachability before changing this branch (§5.1). |
| S2 | Restart completion fold | `R/executor/carrier.rs:689–701` | CPL0, soft A64 | **Kept**, with the native ring deciding its actual selected handler action. Preserve completed progress and outputs. |
| S3 | Host reservation and Drop/CAS | `carrick-kernel/src/kernel/continuation/readiness.rs:90–130,260–267`; `kernel/objects/signal.rs:1521` | host reservations | **Kept** at existing owner. Transfer to native custody is conditional (§5.3). |
| S4 | Soft zone resume: reservation obtained at 1594 and dropped on Finished, replaying Custody and IPC-driving Custody | `R/executor/carrier/soft_a64.rs:1594–1689` | soft A64 | Each proven reroute needs a distinct production row and mutant (§5.3). |
| S5 | ARM `zone_wait_return`: `Handback::Signal` → EINTR | `R/executor/carrier/aarch64.rs:31` | soft A64 | Kept: a zone wait's EINTR is the ring's, restart decided by S7 |
| S6 | CPL0 interrupted ordinal on EINTR | `carrick-x86-cpl0-host/src/cpl0_boot.rs:7143–7153`; `carrick-el1-abi/src/lib.rs:1867,1874` | KVM x86, soft x86 | **Kept**, armed only when completion facts permit restart. |
| S7 | **Ring signal-delivery owner, both ISAs**: `deliver_signal_on_syscall_return`, retained `PendingSignalDelivery`, `restart_forwarded` | `carrick-el1-linux/src/signal_delivery.rs:150–174`, `:273`, `:318–354`; ARM `arm_signal.rs:126`, `:166–190`; x86 `carrick-x86-cpl0/src/linux_personality.rs:513–533`; x86 call sites `carrick-x86-cpl0/src/native_execution.rs:193`, `:307` | ARM EL1 (soft A64, HVF HVPatch ring), x86 CPL0 | **The one owner** L5a routes to |
| S8 | Soft A64 forward completion passes constant restart eligibility | `soft_a64.rs:539–556`; `carrick-softcpu-aarch64-host/src/facade.rs:3173`; `carrick-hal/src/threaded.rs:3310` | soft A64 | **Changed** to the actual interruption eligibility (§5.2). |
| S9 | **HVF twin**: `resume_persistent_continuation` stores restart and reservation; `service_signals_threaded` delivers through host-side `deliver_reserved_signal_with_restart` | `R/mod.rs:1556`, `:1617–1619`, `:2773`, `:2788`, `:2804–2812`; `R/signal.rs:1447–1520`, `:1622–1634`; `R/binding.rs:3616`, `:3783`; `R/zone.rs:1551`, `:1704`; `R/exec.rs:3138` | HVF | Untouched; **deleted at L7b** when HVF joins the carrier lane |
| S10 | Legacy engine frame writers | `carrick-hal/src/sigframe.rs:83`; `carrick-hal/src/x8664_arch.rs:413`, `:460–464`; `carrick-aarch64/src/engine.rs:5478`; `carrick-x86/src/engine.rs:1374` | HVF engine, legacy x86 | Mechanics; untouched |
| S11 | Conformance contract and rows | `conformance-contracts/contracts/el1-signal-delivery-owner.toml:86`, bindings `:95–156`; `carrick-cli/tests/x86_kvm_run.rs:9498`, `:9531`, `:9013`; `carrick-vmm-kvm/tests/cpl0_initial_mm.rs:4567` | x86 only on the CLI | L5a binds its new rows here; no ARM CLI row exists yet |
| S12 | Exec predecessor custody | `R/executor.rs:347–392` (`retarget_exec_replacement`); `carrick-kernel/src/kernel/scheduler.rs:5211`; `R/executor/carrier.rs:355`, `:1068–1095`; `R/executor/cpl0.rs:1317`; `soft_a64.rs:2893` (refuses); `carrick-hal/src/exec_owner.rs:353`, `:392–400`, `:886–901`; `carrick-hal/src/fork_stock.rs:1025–1235` | CPL0; soft A64 refuses exec today | Model W6 (L5a); the soft A64 retarget is L6b |
| S13 | Native signal wake without host reservation | `carrick-kernel/src/kernel/continuation/readiness.rs:530–570`; `kernel/continuation.rs:2802–2804`; `carrick-signal-linux/src/lib.rs:560–580` | native bindings | **Kept** as the single native consumer; trace the handoff to ingress/selection. |
| S14 | Backpressure and native ingress admission | `R/signal_ingress_producer.rs:264–279`; `carrick-el1-abi/src/signal_ingress.rs`; `carrick-el1-linux/src/native_process_runtime.rs:4193–4216,4455–4478` | both image ABIs | **Kept**. Any new transfer requires an exact durable acknowledgement, subject to Q4. |

### 1.4 Locks held across a wait, a callback or host I/O

| Row | Lock | Held across | path:line | L4 verdict |
|---|---|---|---|---|
| K1 | CPL0 physical custody (`Arc<Mutex<Cpl0HostCustody>>`, shared by every CPU, `cpl0_boot.rs:6145`) | the forward callback, which runs dispatch and the embedder's stdout writer (`R/executor/cpl0.rs:528` → `carrick-kernel/src/dispatch/mod.rs:3158` → `dispatch/fs.rs:2041`, `:2062`, `:2073`) | lock `cpl0_boot.rs:7058`, callback `:7081`, implicit unlock `:7103` | **Deleted at L4b** (the #3884 lock; §4.2) |
| K2 | same custody lock | the resumed forward's dispatch and readiness hook | `cpl0_boot.rs:7173` across `:7192` | **Deleted at L4b** |
| K3 | Carrier dispatcher mutex shared by execution workers | Initial dispatch and writer; resumed dispatch and readiness/writer | `carrick-runtime/src/prepare.rs:924,961–965`, `R/executor/cpl0.rs:466–716`, `forward.rs:813–860` | **Narrowed** at both sites in L4b (Q6, §4.2). |
| K4 | `binding` + `guest_idle` + `hardware` | `hardware.handle.kick()` in shutdown and host-signal interrupts | `R/executor/pool.rs:416–432`, `:443–452`, `:581–594` | Kept: a kick is non-blocking; W3 checks the ordering it buys |
| K5 | `SLOT_KICKER` read lock | the slot kicker callback | `carrick-kernel/src/el1_zone.rs:707–717` | Kept (non-blocking callback) |
| K6 | `SoftA64Kick` bound mutex | `seat.kick()` | `carrick-softcpu-aarch64-host/src/facade.rs:2326–2330` | Kept: deliberate ordering against arm/disarm |

Not a defect: soft A64 WFI `park` is a condvar wait that releases its lock
(`facade.rs:2230–2245`), and `wait_for_owner_memory_release` parks with no
lock held (`carrier_loop.rs:690–692`).

### 1.5 What L4 and L5a delete, so nothing becomes a second path

| Deleted | Where | Layer | Replaced by |
|---|---|---|---|
| `IsaExitService`, `LoadedStop`, `IdleStop`, both impls, two test impls | `R/executor/carrier.rs:228–346`; `R/executor/cpl0.rs:986–1315`; `soft_a64.rs:2484–2891`; `carrier/tests.rs:430`, `:1876` | L4c | `service/` dispatcher over `StopEnvelope` |
| `IdleStop` → `GuestIdleExit` remap, and the second `GuestIdleExit` match | `R/executor/carrier.rs:1005–1012`; `R/executor.rs:1909–1921` | L4c | one match on the envelope |
| CPL0 idle raw-port doorbell match | `cpl0_boot.rs:6812–6902` | L4b | `Cpl0Leaf::decode` → `NeutralOp` |
| CPL0 runtime doorbell service, loaded and idle copies | `R/executor/cpl0.rs:1144–1176`, `:1244–1285` | L4b/L4c | one dispatcher arm |
| `StoppedTaskExit`, `SoftA64Stop`, `SoftA64IdleStop` | `carrier_cpu.rs:242`; `soft_a64.rs:85`, `:94` | L4b/L4c | `StopEnvelope<I>` |
| Custody lock across the forward callback (capture and resume) | `cpl0_boot.rs:7058–7103`, `:7173–7192` | L4b | receipt minted under the lock, service under `MmVenue` |
| `RingLeaderHome`, its parameters and the open-coded fallback | P: `seat.rs:217–240`; `carrick-core/src/{entry.rs:476–505,terminal.rs:1423,1441}`; `carrick-el1-linux/src/lifecycle.rs:1379–1405`; `carrick-personality-linux/src/lifecycle.rs:1931–1933` | L4d | Ring release proof, then host `MaintenanceRoot` projection |
| Synchronous owner wait on loaded and idle native Fault first touch | loaded `soft_a64.rs:1094` → `finish_fault_service` `:1124`; idle `:2844` → the same function; synchronous wait `:1199`; direct idle service consumption `R/executor.rs:1855–1858,1911–1914` | L4c | One guard-free parked native Fault ticket and owner-zone continuation for both callers; neither caller waits with a seat held |
| Host reservation refusal/drop sites, where trace and red prove reachability | `forward.rs:883–892`; `soft_a64.rs:1635,1656,1689` | L5a | Exact fresh signal through existing delivery owner (§5) |
| `complete_native_signal_return(value, true)` constant | `soft_a64.rs:556` | L5a.1 | typed interruption eligibility |
| Duplicate native-service ticket holders | `carrick-aarch64/src/persistent.rs:434`, `carrick-x86-cpl0-host/src/cpl0_native_service.rs:24–57` | L4c | moved HAL holder using original ABI ticket |

**Deliberately not deleted here** (each has a named later owner):
HVF's `HvpatchPersistentExecutor`, `poll_with_engine`, `route_outcome` and
the host-side delivery twin `service_signals_threaded` (L7b); soft A64's
`SoftRootLane` (L9a); the thin `run_elf` loops and `X86EngineCore` (L9b);
soft x86's doubled exit mapping (C19, a `follow-up` outside both fences).

**Authority and neutral debt.** L4 adds no dependency from a neutral
crate to `carrick-personality-linux`. `carrick-hal::carrier::stop` names no
Linux type: `NeutralOp` arms are carrier facts, and the Linux lowering
stays in `carrick-runtime`. Each slice runs `just xtask authority-debt --source-only` and
`just xtask neutral-debt`. Both must be flat or
falling, and L4c's deletion of the two `IsaExitService` impls should
lower the runtime's count.

**Executor census (L0, #3950, landed on main after L1's base).** `just
xtask executor-census --check` runs inside `lint-domains-source` and
ratchets four structural counts so they can only fall.

Baseline, from `just xtask executor-census` on `main` `c597b51e8`, which
does not yet include L1:

| Count | Total | By backend |
|---|---|---|
| `dispatch_outcome_match` | 20 | hvf 18, soft_a64 2 |
| `isa_exit_service_impl` | 2 | `SoftA64ExitService` 418 lines, `Cpl0ExitService` 347 lines |
| `service_loop_entry` | 12 | hvf 5, kvm_arm 1, soft_a64 3, x86_cpl0 2, x86_shared 1 |
| `carrier_bypass_entry` | 27 | hvf 15, soft_a64 4, bhyve 2, kvm_arm 2, kvm_x86 2, nvmm 2 |

Three of these counts bind this work:
- `isa_exit_service_impl`: L4c takes it from **2 to 0**, and the
  census deletion mutant in §4.3 checks the replacement. In the same move,
  `service_loop_entry` loses its four `isa_exit_service_entry` sites, the
  two `service_loaded_stop` and the two `service_idle_stop`, so it goes
  from 12 to 8. If the census policy classifies the new dispatcher as a
  service-loop entry at all, it counts once, as `shared`, and the total
  is 9. Either way the count falls, and the L4c mutant that restores one
  ISA-local `service_loaded_stop` also turns `--check` red.
- `dispatch_outcome_match`: a `DispatchOutcome` match outside
  `shared_lowering_files`, which today lists only `forward.rs`. The
  `service/` dispatcher matches `ExecutionStop`, never `DispatchOutcome`.
  A role owner that needs the outcome calls `forward.rs`'s lowering. If
  L4c moves that lowering into `service/`, the destination file replaces
  `forward.rs` in `shared_lowering_files` in the same commit. The
  outcome is never matched in a file that is not on that list.
- `carrier_bypass_entry`: L4 and L5a leave it unchanged. Soft A64's
  `run_single_process*` entries belong to L9a.

The census fails closed on an unclassified production file under a
tracked root, and `carrick-runtime/src` is one. So L4c's new `service/**`
files each need a `file_rules` row in
`scripts/migrate/executor-census-policy.json`, in the same commit. That
file is in L4c's fence. `carrick-hal` and `carrick-sched-core` are not
tracked roots, so `carrier/stop.rs`, `isa.rs` and `seat/op.rs` need no row.
Each slice records the census table at its merge-base and its head in the
PR body.

## 2. Stop authority and operation settlement

### 2.1 Sealed envelope and zone obligations

`carrick-hal::carrier::stop` owns the private fields of
`StopEnvelope<I>`: entry venue, stopped subject, zone obligation,
execution stop and optional native-service ticket. A leaf assembles them
from one authenticated stopped-seat view. The dispatcher can inspect or
consume the envelope through typed projections. It cannot replace its
subject, attach another stop's receipt, or reinterpret a seat lease as a
member or child claim. Use the private owner seal pattern in C21 and
consume the stopped-seat authority when issuing the envelope (§2.2).
`IsaLeaf` and `ParkedContextCodec` carry the ISA mechanics. The shared
runtime dispatcher lowers the operations and has one entry for both
loaded and idle stops. The physical doorbell split stays in the CPL0 leaf.
The execution variants are crossing (the frame receipt), fault (origin
and typed fault custody), kick, halt, and carrier operation (typed
`NeutralOp` plus its request/reply custody). A zone-only stop carries
no execution request. A native-service ticket in `pending` remains
the sole reply right for that request, even if a fault/operation
projection describes the same stop. The loaded/idle dispatcher
consumes the projection and corresponding ticket together.

Venue describes the physical seat. Subject describes whose frame stopped.
A loaded lease may hold its leader, a switched member, a native child or
the maintenance root. An idle peer may carry a crossing and a zone
obligation at the same time. The idle venue is a projection of
L3b’s `IdleProofSource`: `Zone` uses the seat’s authenticated global slot; `Retained` holds the stopped
physical zone and its lease; `Unexposed` is refused by
`SettledIdleSlot::admit_source`. There is no absent-slot success
state or second idle proof issuer. The envelope may carry the resulting
`GuestIdleExit::Idle(SettledIdleSlot)` or, on Linux x86 only, physical
`OwedKick(OwedKick)`; neither changes the subject of a concurrent crossing.

On soft A64 the **loaded** seat runs and settles a real zone slot
(`R/executor/carrier/soft_a64.rs:399–409`). Project
`carrick-softcpu-aarch64-host/src/runner.rs:317–333,493–534` as follows.
The decoder carries authenticated record references and the installed-space
verdict. The dispatcher follows them through the current
`soft_a64.rs:2698–2731` owners.

| Source exit | Envelope obligation | Settlement owner and effect |
|---|---|---|
| Root | Settled slot with no retained member record | Root service owner. Settle any ticket against its own origin. Retain the root-installed or terminal-cleared MM verdict. |
| Parked { own } | Parked own record | Zone park owner retains the ring wait and transfers the exact record to the blocked continuation. No syscall completion or leader save. Installed space is zero. |
| Requeued { own } | Requeued own record | Zone runnable owner takes the runnable handback. No new object wait or duplicate wake. Installed space is zero or the loaded MM. |
| Switched { current, own } | Current record plus optional own record and its existing obligation | Settle the switched record and any ticket against its authenticated member/child identity. Independently preserve the loaded thread's own record if present. No save of current as the leader. Preserve the runner's installed-space check. |

The seat kick from `carrick-hal/src/carrier.rs:400–454` and ARM's
zone owed kick (P20) have distinct owners. Carry the latter through
settlement even on an idle halt or loaded off-root halt. Neither halt can
authorize a leader save.

The pending field holds the **one** neutral host-side retained-service
holder moved to HAL in L4c. It owns the existing
`carrick-core-abi::service::ServiceTicket` with its pin, exact request,
origin and wake delivery. A sealed associated payload carries CPL0 exec
receipt, manifest or grant-window data, or ARM fault selection and payload.
Keep the wire ticket in core-abi. Move the host holder and its tests
from `carrick-aarch64/src/persistent.rs:434–724` and the custody from
`carrick-x86-cpl0-host/src/cpl0_native_service.rs:24–57,284`.
Delete both old holders. ISA-specific edits and reply encoding stay in
the leaves. Use a carrier-private brand seal, including with test-support.
Neither neutral crate gains a personality dependency.

### 2.2 Crossing issuance and discharge

Each real entry publishes **one** stopped epoch on its seat. Under the
same exclusion that keeps the stopped CPU from re-entering, the leaf
authenticates the trap, frame location, subject, and current binding, then
moves the seat's unspent stop authority to the sealed receipt. This is
`Stopped(Unissued) → Stopped(Issued)`. The receipt is the moved
`ProductionForwardFrame`, non-Clone, with the stop epoch and authenticated
authority added. Re-reading an exit, holding a brand seal, or supplying
frame parts cannot issue a second receipt. Validate before issuance. A
failure after issuance returns custody to the owner for retirement or
quarantine. Preserve the private stack bounds and loaded/idle/current-CR3
checks in `carrick-x86-cpl0-host/src/{carrier_cpu.rs:772–809,cpl0_boot.rs:7050–7160}`.
Validate the stored and active MM/ASID and binding context separately
from execution succession.

A loaded crossing uses the actual submission lease generation and its
task/thread identity. An idle CPL0 crossing uses the registered task
binding obtained by `idle_peer_task` (`cpl0_boot.rs:6550–6566`), authenticated
against stopped CR3 and the private slot in the same capture. It binds the
registered binding incarnation and stopped-seat custody as its
authority. The idle venue projects L3b’s `IdleProofSource` at the one
issuer; that projection does not become an independently reusable
crossing token. Do not mint a second idle epoch or infer authority from
a numeric epoch. The binding owner invalidates the incarnation on
replacement/retirement. This venue has no `ExecutionGeneration` from a
submission (`R/executor/cpl0.rs:1286–1290`). Its reply must revalidate
the exact binding, stopped seat and MM before any frame write. A
blocking forward must enter the shared parked-operation owner
with that registered native record, not fail for lack of a loaded
submission. L4b owns removal of the `service_syscall_trap(.., None)`
`Blocked` fatal arm (`R/executor/cpl0.rs:724–727,1309`): it transfers
the receipt and exact record into the host continuation, yields the
idle seat, and requires settled admission and the same binding/MM
authentication before reply. A missing or retired native record refuses
without a frame write. A native idle ticket uses its independent
record/request authority (§4.3). L4b extends the existing
`kernel.scheduler.host-wait-handoff` contract
(`conformance-contracts/contracts/host-wait-handoff.toml`) with a
production idle-context binding and its two-task fixture: task A
issues a blocking forward from the idle CPL0 path and parks; live
task B runs and wakes A; A resumes with the exact result. In a separate
row B sends a signal while A is parked; A follows the typed §2.4
cancellation/settlement rule and cannot write a stale frame or lose its
operation. Restore the fatal `Blocked` arm alone and show the two-task
row red; delete cancellation admission alone and show the signal row
red. Record both rows on KVM and soft x86.

The forward owner is the only discharge authority. After issuance, it
holds the receipt locally or transfers it to the existing
`RetainedForwardSlot`. Change `take` at `R/executor/carrier/forward.rs:606–609`
to an exact operation claim. Under its existing mutex, move
`Retained(id, value)` to `Claimed(id)` and return the value to one
winner. Keep the claim key through `Discharged(id)` until the exact
registration has drained. On ordinary completion, the forward owner
finishes that drain and transitions `Discharged(id) → Empty` before
returning the frame commit to guest entry. A second blocking forward
from that thread can then retain a new receipt; no occupied-slot
`TrapError` is permitted. Cancellation and terminal drain use the same
exact transition. A matched racing loser gets no work and
can leave a cancellation cause on the same operation gate. A missing
live operation or foreign claimant remains an invariant refusal.
Re-park moves `Claimed(id)` back to retained custody under the
continuation transfer, and terminal drain retires any old key before
admitting a new crossing. Prove the runtime arbitration on that slot
(W5). Completion consumes the receipt **once** at frame commit. Admission and loading borrow proof or transfer custody.
They do not discharge it. Completion checks are effect-free until commit.
A stale or wrong-context refusal carries custody back to the settlement
owner. It retires a proven stale/terminal crossing or quarantines a
broken invariant, without writing either image.

The same drain runs on cancellation, group exit, terminal disposition,
exec and quarantine. It removes the exact outstanding issuance,
withdraws the wait if present and drops frame/pin custody with no guest
write. Use the terminal arms at `R/executor/cpl0.rs:744–759` and
`R/executor/carrier/soft_a64.rs:2203–2212,2626` as explicit discharge sites.
Errors and unwind go through the owning guard's quarantine cleanup.
Mark the token must-use; diagnose an armed drop only after the owner
guarantees this cleanup on all paths. An exit never relies on a Drop
assertion to retire the operation.

### 2.3 Ordinary succession and image replacement

The parked forward is keyed to the exact blocked continuation and
registration, the task/thread identity, and immutable image custody.
Under the existing scheduler/thread lease handoff, the continuation owner
issues a one-use resume grant from the **actual** continuation carried by
the successor lease, using the authentication in
`carrick-kernel/src/kernel/continuation.rs:2962–3005`. It binds the retained
slot operation, predecessor authority and admitted generation. Use this
check before carrier load for a retained operation, and pass the grant
into continuation consumption so there is one succession check.
In `carrick-kernel/src/kernel/objects/thread.rs:2570–2636`, a latched
wake/control can publish Runnable directly at the settlement generation
(+1). A later wake first crosses Blocked and reaches +2, which
`kernel/scheduler.rs:6695–6719` exercises. Neither numeric delta alone
confers authority.
`R/executor/carrier.rs:1028–1034` loads the admitted generation. On a
lease that re-parks without consuming the continuation, move the parked
authorization with `ContinuationAuthority::rebind_execution_generation`
(`continuation.rs:418–426`, called by the carry-through path at
`objects/thread.rs:2672`), invalidate the unspent grant and rebind the
receipt's effective continuation stamp in that transaction. The original
stop epoch remains the receipt's issuance identity. A yielded seat can issue a later, distinct epoch while the
old receipt is in the retained operation. The old epoch is valid only
through that operation's custody and grant. If redispatch
produces a new blocked continuation, the same owner hands that same
receipt to the new registration at park commit. No recapture. CPL0 keeps
the authenticated original-slot restriction at `cpl0_boot.rs:7171`;
seat selection must honor it until a separate witnessed migration exists.

An exec successor inherits the scheduler's running claim and successor
binding, **without** inheriting the predecessor operation or receipt.
The exec owner closes the predecessor's resume and commit gate at
publication. Use the existing kernel execution invalidation, including
the switching-out branch of `kernel/objects/thread.rs:2769–2803`,
and propagate the exact invalidation to the runtime retained slot.
The owner that still holds a receipt acknowledges revocation and
retires it. No alternate consumer can free that receipt. The runtime
retarget transaction (`R/executor.rs:347–426`,
`kernel/scheduler.rs:5211`) names only successor binding custody. Keep image identity
and MM/ASID checks at load/reply as independent backstops. A refusal before
publication leaves predecessor custody in place. After publication,
retarget or resolver failure quarantines the carrier through the existing
fail-stop path. Neither image may re-enter through an old proof.

### 2.4 Park and cancel transitions

The neutral transition function lives in `carrick-sched-core::seat::op`.
Runtime `OwnerWait` becomes owned state of this machine. Move its
settlement decision (`R/owner_wait.rs:36–53`). Keep type-dependent actions
at the existing registration and zone owners. Q1's settlement owner
claims the operation; wait sources publish observations. There is no
`WakeLatch`. The current cancellation/event gates must prove both W2
paths. If either fails, repair that gate at its owner instead of installing
another wake mechanism.

| State and input | Transition and owner |
|---|---|
| Live, operation would block | Operation owner publishes exact operation and Prepared registration while still responsible for the stopped frame/ticket. Enter Preparing; cancellation addressing that registration can already win. Capture the release condition before handing over custody. |
| Preparing, yield | Worker drops MM/dispatcher/zone/seat guards (including temporary register overrides), publishes retained custody and yields its execution claim through the scheduler handoff. Only a guard-free operation can enter Handoff. Until this transfer the submitting worker owns cleanup; a canceller can close admission and record cause without taking guards from it. |
| Preparing or Handoff, cancellation | Exact registration records the typed cause, closes admission and schedules settlement independently of holder release. Preparing acknowledges the transfer or retires locally; Handoff owner withdraws any partially attached subscription. Handoff probes the cancellation source before attempting enrolment. Publication before the handoff and agreement with the enrolment gate cover the gap. |
| Handoff, enrol/recheck | Scheduler/wait source attaches to the existing release or continuation subscription, then probes once. A release or event published first stays visible; an enrolment after cancellation refuses. Unready → Parked; a ready observation → ReadyUnsettled. No worker sleeps on the holder. |
| Parked, wake or cancellation | Existing event publication schedules the settlement owner. On cancel, withdraw even if no release ever arrives; drain only admitted in-flight callbacks and run cleanup off the yielded seat. A late release is stale. |
| ReadyUnsettled, settle | Settlement owner samples typed cancellation, releases the wait dependency/subscriptions, then samples again as part of claiming the exact resume admission. A cause retires; success yields a one-use Settled grant. Both immediate and scheduled readiness take these transitions. |
| Settled, load or cancellation | Consume the grant under the existing exact admission/lease transition. Cancellation published before admission revokes it, with its typed cause. After admission the loaded owner observes cancellation at the next service boundary and before frame commit, with terminal/exec closing that same commit gate. Readiness alone supplies no load entry. A Busy seat admission returns the owned operation through Handoff, requiring a fresh grant. |
| Cancelling, including exec/exit drain | One claimant closes event and completion admission, removes the retained slot item, removes subscriptions/events, then retires receipt and pin or transfers native fatal custody (§5). It finishes the scheduler claim exactly once. Losing claims may observe settlement but cannot reply, retry guest entry or free again. |

For a host continuation, implement this through the existing
`carrick-kernel/src/kernel/continuation/wait_service.rs:604–641,721–747`
registration gate. `publish_event` can win in Prepared; `cancel_exact`
covers Prepared, Enrolled and Ready, closes admission, removes the event
and subscriptions and drains admitted work. Preserve its reason through
settlement (`NativeFatal`, group exit, carrier death, exec supersession
and operation cancellation retain their distinct meanings). Finish the
worker unbind/release in `kernel/scheduler.rs:5104–5154` even if the
target died mid-transfer. For a zone record, `claim_for_host` publishes
incarnation-tagged cancellation before attempting transfer. The winner
uses and retires the exact handback; on already-held/deferred custody
the record's current owner observes cancellation and routes settlement.
There is no second queue for the ring's object wait. Owner-memory
release uses its existing release ticket's enrol/probe operation.
Post-enrolment cancellation detaches the exact waiter through the
object-wait owner’s existing detach operation
(`carrick-sched-core/src/object_wait.rs:785,921`);
`ReleaseTicket::cancel` handles only pre-park custody. Both paths
sample the typed cause before pin release. Prove the last admitted edit relinquished custody. The memory-owner
holder need never release its independent resource for cancellation to
finish.

## 3. Production transition models and perturbations

Each model calls its production transition at the listed owner. Factor a
transition down only if production uses the factored function and the
adapter has its own real-entry witness. Use production gates to pause
timing at actual boundaries; inject no wake, event, receipt or lease.
Record each negative's unchanged state, each mutant independently, and
10/10 under approved load for each timing-sensitive live row.

| ID | Owner and row | Independent mutants |
|---|---|---|
| W1 | L4a: sched-core release-ticket enrol/probe, kernel wait registration and scheduler handoff. Two live threads on each pool; release before enrol and during attachment; cancel in Preparing and Handoff while the holder remains held. Assert withdrawal, one retirement, no seat held and no late work. | Delete post-enrol probe; delete pre-enrol cancellation check; admit a subscription after cancel; suppress cancellation scheduling when the holder never releases; skip scheduler handoff cleanup. |
| W2 | L4a: kernel wait-service exact event/cancel gate on Prepared, Enrolled and Ready; sched-core's real zone `claim_for_host` on Held/Parked and late handback; op-machine ready-to-settled transitions. On ARM and x86, ready then fatal before load, cancel across wait-dependency release, and cancel/exec/exit while a callback is admitted. Assert cause, drain, one cleanup, no frame commit. | Independently remove cancellation in each registration phase, zone intent publication, exact-record/sequence validation, withdrawal/drain, either typed cause sample, settled-grant requirement in load, and revocation when cancellation wins immediately before admission or commit. W5 also checks the slot race. |
| W3 | L4a: runtime `executor.rs:1830–1851,1882–1907` physical and zone arm/probe scopes, `carrier.rs:945–967` loaded entry, HAL's actual `ArmedKick`. Publish work between arm and probe. Include a physical idle peer, a zone idle peer and loaded pre-entry. | Move each arm after its probe on its own, delete each post-arm recheck on its own, and clear the ARM owed kick at each halt boundary independently (P20). For P20’s L3b x86 path, independently suppress the guest vector in `run_idle_peer`, remove physical `OwedKick` re-entry, move that re-entry after the host-queue probe, accept `Unexposed` as idle, remove the SwitchedRecord → InstalledSpace progress check, or accept `OwedKick` on the zone lane; each must make a real physical/zone idle witness red. W3 covers KVM and soft x86 for `OwedKick`; soft A64 covers its own ARM obligation and shared `Zone`/`Unexposed` admission. |
| W4 | L4a kernel succession, L4b receipt adapter: a real retained read resumes through both +1 (ready at handoff) and +2 (parked then woken), with distinct event/lease stamps. Force multiple real admission deferrals and re-parks of the same continuation, then a redispatch/re-park with a replacement registration. Assert original operation and exact bytes/offset once. Try foreign/stale succession; see W6 for actual exec. | Delete grant transfer (exercise both edges), drop rebind on unconsumed re-park, omit transfer to the new registration, remove exact operation/lease check, or substitute capture-generation equality. Mutate stale-image rejection separately in W6. |
| W5 | L4b after receipt introduction: `RetainedForwardSlot` production arbitration in runtime, coupled to resume and termination (L4c adds ARM adapters). Resume races cancel on the same captured crossing. Test duplicate capture and stale refusal followed by explicit retirement through the real seat API. Add two consecutive blocking forwards by the same live thread; the second must retain and complete after the first commit and drain. | Split the slot claim into observation then take; remove one-use issuance; skip terminal discharge at each terminal site; skip refusal cleanup, or leave `Discharged(id)` behind after normal commit. Clone and brand/constructor compile-fail probes are separate from the runtime model. |
| W6 | L5a: real CPL0 exec publication and retarget while a sibling forward is retained. Include identity reuse: a leader's forward is retained while a non-leader execs; `terminate_siblings` drains the leader before `transfer_runner_to` and `publish_visible_tid(replacement_tid)` (`kernel/exec.rs:644–682`), and `Cpl0TaskBinding::exec_transferred` refuses the old binding. Cover pre-publication refusal and post-publication resolver/retarget failure (`executor.rs:391–426`). | Delete predecessor drain, stale-image rejection, resolver/publication check, loaded retarget, transferred-binding guard or each fail-stop branch separately. |
| W7 | L5a: runtime `route_resume_effects` and the ring pre-frame decision at their owners. Couple exact wake/selection/return through trace-backed rows. If the crossing is required, model ingress and its acknowledgement at the production queue and escrow owners. | Restore refusal only on a witnessed reservation path. Delete the fresh pre-frame adapter, exact attribution or each reachable ingress ownership edge independently (§5). |

Place W1/W2/W4's neutral parts in the sched-core and kernel owner test
modules, W3's arm ordering beside the runtime entry and HAL adapter,
W5 beside `carrier/forward.rs`, W6 beside scheduler/exec resolver and
runtime retarget, W7 beside runtime forward and the actual ring/ingress
owner. A sched-core test may not substitute for any of the latter.
Keep the current Loom preemption bound. Record the last ten durations
against the job timeout; if new coverage leaves under 25% headroom,
add shard C with its justfile/workflow wiring and known-answer run.
Any new required work records headroom and the gate affected.

## 4. Implementation slices and fences

L4 joins the ARM and x86 stacks after L3c. L3a/#3997 closed without
landing; its native Fault work is owned by L4c, so it is not a join
dependency. L2c/#3961 and #3965 both land: L2c owns admission; #3965 owns design-R and its release
consumer. L4 uses both as landed, and L4d waits for #3965. Stacked slices
land in order, collapsed, each on one issue under #3980.

The fences below cover the production owners, their module declarations
and owner-local tests. Common evidence files are the named CLI test targets
`crates/carrick-cli/tests/{x86_kvm_run,a64_soft_run}.rs`, their fixtures,
the relevant conformance bindings, retirement entries for moved/deleted
tests, and the census policy for new tracked runtime files. Only slices
with added Loom work can add the shard C wiring if needed. Refresh the
inventory and exact fence against the joined head before cutting each
brief. Expand a fence in the issue/design before editing another owner.
No HVF production files are in L4/L5a. Run `cross-check-macos` because
HVF compiles against the neutral interfaces.

### 4.1 L4a — parked operation and admission

Fence: `carrick-sched-core/src/{seat.rs,seat/**,refusal.rs,lib.rs}`
(operation, release and zone claim only);
`carrick-kernel/src/kernel/{continuation.rs,continuation/wait_service.rs,scheduler.rs,objects/thread.rs}`
(exact wait/lease transitions); `carrick-kernel/src/dispatch/carrier_loop.rs`
(existing owner-zone continuation); runtime `R/{owner_wait.rs,executor.rs,executor/backend.rs,
executor/carrier.rs,executor/carrier/forward.rs,executor/carrier/soft_a64.rs}`
(wait, admission and kick adapters); `carrick-hal/src/carrier.rs`;
`carrick-runtime/src/prepare.rs` pool controls and a KVM pool test under
`carrick-vmm-kvm/tests/` plus the soft A64 pool test in runtime.
Scope excludes L4c first-touch service for both loaded and idle native
Fault tickets and the L4b receipt.

Use `assemble_cpl0_root_pool` (`prepare.rs:904`) and `run_soft_a64_root`
(`soft_a64.rs:2953`). Pause the actual handoff/entry edges with
`carrier-pool-test-control` (cf. `prepare.rs:795`,
`soft_a64.rs:2963`); the other guest thread, scheduler and real wait
source drive the events. Run W1–W4 at the owners named in §3. W4's
receipt adapter is added and exercised in L4b/L4c. Keep hook-free CLI
controls. Record production reds at lane start; where behavior is
already green, use it as a control with the site deletion mutants and
claim the structural move.

### 4.2 L4b — CPL0 leaf, receipt and lock narrowing

Fence: HAL `src/lib.rs`, `src/carrier.rs` and new
`src/{isa.rs,carrier/stop.rs}`; runtime `R/executor/{cpl0.rs,cpl0/**,
carrier.rs,carrier/forward.rs,carrier/forward/**}` and the forward
dispatcher preparation in `carrick-runtime/src/prepare.rs`;
`carrick-x86-cpl0-host/src/{carrier_cpu.rs,cpl0_boot.rs}`;
`carrick-kernel/src/dispatch/{mod.rs,fs.rs,resources.rs}` (stdio
preparation, sink and ownership only);
`carrick-runtime/tests/{kvm_topology,soft_topology}.rs` and external
receipt compile probes.

- Merge loaded and idle doorbell decoding (C1–C4); keep the
  `idle_peer_host_files` count and the typed idle `RootSettled` invariant.
  For each moved doorbell arm, run the real service row in each reachable
  venue and remove that route alone. Include a peer root-exec `NotHere`
  handback with no state consumption and a root seal/retarget row with
  one settlement and fenced re-entry (design v2 L4(a)/(b)).
- Apply §§2.2–2.3 to capture/complete and retained dispatch. In KVM
  and soft x86, exercise repeated capture, wrong task, wrong slot,
  wrong binding/MM/ASID, stale idle binding incarnation or stopped-seat custody, stale loaded successor and
  stale refusal followed by retirement. Check the original outstanding
  receipt, stack bytes and seat phase after each refusal, then prove
  valid completion or retirement and fresh capture. Remove each check
  separately. Bind the idle CPL0 path to the extended
  `kernel.scheduler.host-wait-handoff` contract: task A blocks in the
  idle context; task B runs and wakes it; A gets the exact reply.
  Send a signal during A's park in a second row and verify typed §2.4
  cancellation. Restore the fatal `Blocked` arm and remove the
  cancellation edge separately; each row must go red. Run W4/W5,
  including group exit beside a live worker and
  terminal dispatch that bypasses frame completion. Test external
  receipt/envelope construction, field mutation, foreign brand,
  repeated consume and clone with and without test-support. Pin the
  important diagnostic codes in compile-fail doctests.
- Both custody locks spanning capture and resumed dispatch go
  (`cpl0_boot.rs:7058–7103,7173–7192`). Q6 already triggers: one
  dispatcher mutex is shared (`prepare.rs:924,961–965`) and spans the
  writer on initial and resumed paths (K3). Under short custody capture
  and pin the exact MM/frame. Under the dispatcher mutex prepare the
  existing stdio route and bytes into owned work with an exact sink
  handle, reusing `dispatch/fs.rs:1987–2079` and
  `dispatch/mod.rs:3158`. Invoke the sink outside both guards via
  existing host-work machinery where it already yields, preserving
  the offset, order, errors and completion authority. Narrow the
  resumed dispatch/readiness scope too. Hold no dispatcher/custody
  guard while calling a sink or yielding. Reacquire only for
  authenticated completion. The sink's own per-writer synchronization
  remains local to that writer.
- Port #3884's `kvm_service_panic_ends_run` and
  `soft_service_panic_ends_run` rows or reuse them if landed (SIGABRT
  134, admission closed, custody reusable in a fresh run). Use two
  independent cross-CPU progress rows: A blocks in the **initial**
  sink, and A blocks in the sink reached by **resumed** dispatch after
  a real enrolled wait. B completes an unrelated forward while A is
  stopped at each callback. Record proof of the resumed path, not
  entry into the initial callback again. Restore K1, K2, initial K3
  and resumed K3 one at a time; the matching progress row goes red.
- Drive idle HLT and loaded off-root HLT on the real leaves (v2 L4(c)).
  Mutate leader-save selection and kick retention independently in
  each venue. Use KVM, soft x86, `build-cpl0` and the macOS cross-check.

### 4.3 L4c — soft zone stop, one dispatcher, and idle fault deferral

Fence: runtime `R/{executor.rs,executor/backend.rs,executor/cpl0.rs,
executor/carrier.rs,executor/carrier/tests.rs,executor/carrier/forward.rs,
executor/carrier/soft_a64.rs,executor/service/**}`;
`carrick-softcpu-aarch64-host/src/{runner.rs,facade.rs}` (zone stop and
retained service adapter); `carrick-aarch64/src/persistent.rs` and its
service consumers/tests; `carrick-x86-cpl0-host/src/{cpl0_native_service.rs,
cpl0_boot.rs}`; neutral holder in HAL `src/carrier/{stop.rs,native_service.rs}`
and declaration; `carrick-kernel/src/dispatch/carrier_loop.rs` (existing
first-touch prepare/enrol/edit split), sched-core service/wait tests and
core-abi service tests for existing ticket semantics;
`scripts/migrate/executor-census-policy.json`. The shared backend's
legacy HVF adapter remains pending L7b.

Map the four soft zone outcomes in §2.1 and migrate the two
`IsaExitService` implementations and the dispatcher tests to one
`executor/service/` entry. Remove the carrier idle remap and join the
physical/zone post-wait matches at one pool boundary. This joined match
keeps L3b’s physical `OwedKick(OwedKick)` re-entry of the same peer under
a fresh arm before **any** host queue probe, task selection or task load
on its occupied slot. The Linux x86 `settle_owed_guest_idle` helper retains the exact
physical lease across each guest scheduler entry, called before the
host queue probe. Every real exit with an occupied slot re-enters the
same lease under a fresh arm: a runnable native thread keeps its switched
record across a syscall trap, a doorbell, or a second host kick that lands
before the guest takes its reschedule vector, so a repeated
`IdleSettlementPhase` is the guest still owning its CPU, not a failure
(#4008 hosted soft x86). A vacant `Idle` proof, a parked `Service`, a
`RootExit` or an `Unsupported` stop leaves through the caller's ordinary
idle-exit handling.
The CPL0 leaf queues the guest vector once on a switched record in
`run_idle_peer` before the issuer reads the stopped words. No new
wait/retry budget or host polling is introduced. The joined match keeps
`OwedKick` fatal on the Linux x86 zone lane and refuses
`Unexposed` on every lane; the envelope merely projects `IdleProofSource` via
`SettledIdleSlot::admit_source`, without another issuer. Delete the
CPL0 guest-vector route, physical re-entry, move
the re-entry after the host-queue probe, accept `Unexposed`, and accept
zone `OwedKick` one site at a time; each has a production red
row on KVM and soft x86. Soft A64 exercises the shared `Zone`/`Unexposed`
proof path, but its build has no `OwedKick` variant. The persistent
HVF adapter may still supply a legacy `GuestIdleExit` to that boundary. Migrate tests
with the neutral holder, co-locating portable claim/reply/cancel tests
at the owner and live tests in the carriers. Each old holder is
deleted in this slice. Probe its external construction, mutation,
foreign key/brand and accessor/derivation with and without test-support.
Use production native-service intake, supply and reply on both ISAs
with asymmetric request/payload values, a stale-incarnation negative,
and deletion of each leaf's route and authentication. Use the existing
`#3901` pipe custody, epoll-pwait custody and untouched-page soft A64
EL1-resolved negative controls (`a64_soft_run.rs:460,481,504`) plus real stops exercising each
mapping, including Switched with and without own. Delete each mapping,
its space validation and each dispatcher route separately. Restoring
either old service implementation is a structural census mutant.

**L4c native Fault first touch, loaded and idle.** Both callers own the
same `ServiceOperation::Fault` obligation: the loaded `finish_service` at
`soft_a64.rs:1094` calls `finish_fault_service` at `:1124`, and the idle
service at `:2844` calls that same function. The synchronous
`resolve_host_first_touch_with_owner_wait` call at `:1199` holds the
execution seat through an owner-memory wait. L4c replaces that call for
**both** callers with one retained Fault operation; L3a/#3997 landed no
preparation or seat-release code. The idle fallback currently finishes
immediately through `R/executor.rs:1855–1858,1911–1914` and
`R/executor/backend.rs:1189–1196`; route its ticket into the same
preparation before either immediate-finish path.

Prepare from the existing `BlockedContinuation::from_fault_owner_zone_park`
(`carrick-kernel/src/kernel/continuation.rs:1934`) using the Fault origin,
exact EL1 member execution lease and owner-zone wait. The retained operation
owns the original native ticket, fault selection, request origin, MM/ASID,
region pin and reply destination while the seat is released. The continuation
is the single owner of wait/cancel admission (§2.4); this is not a second
synchronous owner wait. Authenticate the ticket against the EL1 member
identity and its current binding/record incarnation on preparation and again
before edit and reply. A switched or parked stop may carry a member other
than the loaded host thread, so the latter must never supply the identity.

| Step | Loaded and idle Fault owner and transition |
|---|---|
| Intake | The leaf consumes the exact service notice and validates request identity/origin, EL1 member binding, MM and fault selection. Move ticket and pin into the stop; retain loaded or idle affiliation for seat reacquisition, not as the semantic identity. |
| Busy | Prepare the Fault owner-zone continuation and use the existing owner-release ticket. Preserve fault selection, reply destination and pin. Restore maintenance TTBR0 after any temporary target install, including failure. Release engine/MM, dispatcher and zone guards and the physical seat before Handoff. Retain the operation only; neither caller replies or synchronously parks a worker. |
| Wake | The op owner obtains Settled admission, then a seat eligible for the exact engine/zone/MM edit. Another task may have used that seat. Revalidate the ticket's EL1 member record/incarnation/request and current MM/ASID before installing target TTBR0. On another Busy, restore TTBR0, yield and re-enrol with the same ticket. |
| Finish | The authenticated engine owner makes the edit/TLBI, restores TTBR0, then supplies exactly one reply through the existing ticket transition and kicks the returned wake targets. Cancel/stale/exit withdraws and takes the exact ticket through its native cancellation/terminal owner without editing the stale MM or replying success. Hold the pin through reply or revocation; quarantine an irreconcilable ownership loss. |

**First step of each red-first row: runtime reachability preflight.** At
`finish_fault_service`, use an access that actually produces a native
`ServiceOperation::Fault` ticket, such as a guest access to an unprepared
file-backed page. Run it separately through loaded and idle callers. Record
the caller, ticket's EL1 member/thread and MM binding, fault VA and access
kind at that entry, plus the observed owner wait. An untouched anonymous
page is an EL1-resolved negative control (`a64_soft_run.rs:460,481,504`),
not the L4 red witness: preflight 49064929118 observed no loaded or idle
native Fault ticket from that shape. If neither caller reaches the entry,
mark the native Fault claim **unreachable**, as §5.3 does for R6; do not
claim a red witness or land a deletion on that basis. A caller claimed as
covered must have its own observed ticket and deletion red.

For each reachable caller, pause the actual owner-memory holder after the
ticket reaches `finish_fault_service`. Prove a distinct runnable guest
claims the yielded capacity before release; check saved MM, resumed fault
data and exactly one reply with the seat pool at capacity. For idle, also
exercise the direct immediate-finish bypasses. A second schedule cancels
before release, then reuses the seat/record and rejects the late wake; a
stale-origin row presents another request/incarnation and leaves both
unchanged. Mutate the **loaded** route to restore its synchronous
`resolve_host_first_touch_with_owner_wait` at `:1199`, then mutate the
**idle** route independently; each must make its own capacity row red.
Delete each caller's preparation/seat-release site alone and require its
row to fail. Mutate each idle immediate-finish bypass, TTBR0 restoration,
seat eligibility, EL1-member ticket authentication, cancellation withdrawal,
and suppressed or duplicate reply separately. Hosted soft A64 live evidence;
KVM x86/soft x86 exercise the shared ticket holder and dispatcher.

### 4.4 L4d — ring exit authority precedes MaintenanceRoot

Fence: `carrick-sched-core/src/{seat.rs,lib.rs}` release checks;
`carrick-core/src/{entry.rs,terminal.rs}`; `carrick-el1-linux/src/lifecycle.rs`;
`carrick-personality-linux/src/lifecycle.rs`;
`carrick-core/tests/entry_completion.rs`; HAL stop subject and the
runtime decoder/save adapters `R/executor/{cpl0.rs,carrier.rs,
carrier/soft_a64.rs}` and CPL0 engine's existing load/save subject
checks in `cpl0_boot.rs`.

At raw exit, the freestanding ring owns the transition. #3965 at
`4f060f02b854c095fc85b38a030682eae06dd044` supplies
`RingMemberRegistration<O>`, `RingLeaderIdentityRetirementReceipt<O>`
and `remove_exact_ring_member` (`carrick-core/src/terminal.rs:156–250`;
`for_ring_leader` now at `:1658`). Keep that receipt as the **only**
post-unregister close authority. The ring release proof below
authenticates a different fact: home versus switched slot release.
ZoneTerminal publication and that slot release precede exact registry
removal/RegistryRetired. Only the resulting retirement receipt authorizes
Notified and then Settled; no host envelope or release proof can replace
it. A failed slot release or registration removal leaves no close
receipt, notification or terminal settlement. Witness each ordering
edge and reject wrong-registration removal before any close effect.

A caller receives a release proof from the current slot owner API; it cannot
construct one from a record number or host stop subject. Use
`ZoneTables` slot/current/host-record and the exact exiting
`RecordRef` and binding already read by
`carrick-el1-linux/src/lifecycle.rs:1379–1401` and
`carrick-personality-linux/src/lifecycle.rs:1921–1943` on #3965.
Move that resolution into an opaque ring-side release proof validated
at `carrick-core/src/entry.rs:478–505`. Its home case requires no
current, matching host-record, `Claim::Free` and home = slot; its
switched case requires current == exact record incarnation and an
on-CPU claim for that slot. Check exact member/binding and existing
leader eligibility before membership commit. Both releases revalidate
before terminal mutation and never fall back from a mismatched
switched claim to home. Use the existing
`release_host_home_with`/`release_current_with` commits
(`carrick-sched-core/src/lib.rs:6240–6267,7129–7179`), preserving
rollback, terminal publication and custody checks. This replaces
`RingLeaderHome`, its threaded parameters and the open-coded fallback
without requiring a HAL dependency in the ring.

After ring release, existing terminal/slot, loaded binding and active
MM facts allow the leaf to project `MaintenanceRoot`. That host
subject forbids saving state as the exited leader; it does not decide
the earlier ring release. Production raw exit beside a sibling
exercises home release and switched release with separate wrong
record, wrong incarnation and wrong claim negatives at the real
retirement boundary. Assert no terminal publish, membership change
or record release on rejection. Remove each ring validation or route
separately. Also mutate the later save projection independently. Independently
remove `remove_exact_ring_member` or bypass its sealed retirement
receipt; the wrong-registration and no-close rows must fail.
Reuse #3965's `x86_root_raw_exit_sibling.S` on KVM and soft x86
and add the switched and negative rows. ARM's scheduler also calls
`exit_record_id` (`lifecycle.rs:923–925`); cover reachable releases on
soft A64, and cite the exact venue mechanic for any unreachable one.
Port `entry_completion.rs:3679–3693` into stronger owner tests with
retirement entries.

### 4.5 L5a — trace, red rows, and bounded implementation fences

L5a.0 is a read-only trace followed by red-first CLI rows (§5.1).
Runtime report/trace points, if needed, are restricted to the actual
producer, wait/resume, bridge/ingress and ring selection owners below.
Use the existing Carrick trace and report plumbing. The carrier report
owner is `R/executor/carrier.rs:77–87`; the observable run report
owner is `carrick-observability/src/compat.rs`. Fence any added trace
point with its declaration and consumer before cutting L5a.0.
Publish the ownership matrix and proposed branch in the issue before
L5a.1. A route without real reachability or a changed claim goes back
to the director before an ABI or guest policy change.

L5a.1 native fence: kernel `src/kernel/{continuation.rs,
continuation/readiness.rs,objects/signal.rs,scheduler.rs}` (interruption
and retirement only); runtime `R/{executor.rs,executor/cpl0.rs,
executor/carrier.rs,executor/carrier/forward.rs,executor/carrier/forward/**,
executor/carrier/soft_a64.rs,zone.rs,signal_ingress_producer.rs}` (actual
resume/ingress/retarget owners); HAL `src/{isa.rs,exec_owner.rs}` as
needed for typed completion and retarget; CPL0
`cpl0_boot.rs` and `carrick-x86-cpl0/src/{linux_personality.rs,native_execution.rs}`;
soft host `facade.rs`; `carrick-el1-linux/src/{signal_delivery.rs,
native_process_runtime.rs,arm_signal.rs}`; run-report counters and
their owner-local tests; `conformance-contracts/contracts/el1-signal-delivery-owner.toml`;
replacement of `carrier/forward/tests.rs:263` and its exact
`.github/retired-tests/` entry (or the current retirement manifest).
Keep the non-reservation behavior as a control.

Only the separately approved crossing extension adds
`carrick-el1-abi/src/signal_ingress.rs`, `carrick-el1-abi/src/{lib.rs,image_layout_tests.rs}` and the ARM EL1
and x86 CPL0 image-side layout assertions, `carrick-abi` logical record types,
`carrick-kernel/src/signal_ingress_producer.rs` and
`carrick-signal-linux/src/lib.rs` if escrow/bridge ownership requires
them. The runtime producer and ring consumer are in the native fence
above; the extension names the precise queue, ack and counter sites
before code. Every layout assertion pins literal size, alignment and
all offsets for both image ABIs. Prove a wrong version/record is refused
without admission. No ABI change ships on a native-only trace.

L5a(d) is the separately committed exec witness in §5.4. The three
soft zone sites get separate rows and mutants only if traced to the
signal ownership change (§5.3). Leave unexercised routes in place and
exclude them from the deletion claim. Run KVM x86, soft x86 and hosted
soft A64, plus `build-cpl0` and `cross-check-macos`. Compare the #1090
restart and no-restart results with the native Linux oracle; track the
arm64 Docker-oracle row as a follow-up outside the code PR.

Each implementation PR supplies the exact `ISA witnesses:` line with
the committed, non-ignored test names. This PR changes only Markdown.

## 5. L5a — deliver the signal that interrupted the continuation

### 5.1 R0 starts with an ownership trace

There is a conditional refusal in
`R/executor/carrier/forward.rs:789–812,883–892`: if resume actually
returns `ReservedSignal`, the runtime drops it and completes with
EINTR. Its Drop requeues the exact original pending entry
(`kernel/continuation/readiness.rs:90–130,260–267`,
`kernel/objects/signal.rs:1521`). The injected-reservation unit test
shows that branch, with no production reachability claim.

Native-owned bindings take a different path.
`kernel/continuation/readiness.rs:530–570` returns plain `Signal` from
native pending or a bridge claim; `continuation.rs:2802–2804` yields no
host reservation. CPL0 commits native ownership at
`R/executor/cpl0.rs:1020–1031`, the bridge claims process waiters at
`carrick-signal-linux/src/lib.rs:560–580`, and the carriers publish
ingress before resume (`R/executor/carrier.rs:929–938`,
`R/executor/carrier/soft_a64.rs:2532–2538`). The bridge claim establishes
a waiter for a pending set; a boolean or signal number by itself is
insufficient evidence that a specific event was later delivered.

Trace one actual retained read interrupted by a second live thread on
KVM x86, soft x86 and soft A64, with and without SA_RESTART. Correlate
the continuation/wake registration, task/member incarnation and
image, readiness variant and native-owner bit, bridge claim or ring
pending witness, ingress publication **and admission**, the exact
ring selection, disposition, resulting handler frame and return (or
terminal transfer). Use distinct signal identities and payloads so
another pending event cannot satisfy R0. Also trace the #1090 in-zone
pipe case and record unsupported or different paths explicitly. Use
existing trace points where they carry those facts. The read-only
pass records available values from the actual entry, and any missing
attribution is then supplied by L5a.0's trace points. The resulting
run receipt pairs the wake to delivery or terminal outcome, with a
count of exact consumption and requeue where applicable.

- **Native owner observed:** use the selection/claim receipt of that
  actual path. Reuse the bridge claim and ring pending custody to
  qualify the exact interrupted member. If the wake only names a
  pending set, correlate the actual admitted event/selection at the
  ring boundary before making a claim about a specific signal. Do
  not fabricate a host reservation or claim one requeue on main.
  Record guest assertions and attribution red/green from the real
  run. Use the existing native authority and the pre-frame path
  below, with no host reserved-delivery record.
- **Host reservation observed:** record the production producer,
  venue, binding mode and exact reservation (with one consumption or
  requeue). Witness this independently of the native path. If its
  current owner can deliver on this path, use that owner. If it
  actually needs transfer to the native ring, bring §5.3's
  ownership/ABI proposal back to the director with this trace.
- **Neither path establishes the claimed defect:** keep green rows
  as controls and return to #1090 with the trace for a narrower claim
  or a new reproducer. A normal green restart case or an injected
  host reservation cannot satisfy the v2 red.

HVF's host-owned `deliver_reserved_signal_with_restart`
(`R/signal.rs:1490`, `R/mod.rs:2773–2812`) is an existing second
venue, retired at L7b. L5a uses the existing native ring owner for
native bindings and adds no third signal-delivery implementation.

### 5.2 One fresh pre-frame decision

At the existing continuation completion
(`carrick-kernel/src/kernel/continuation.rs:2802–2894`), carry
interruption facts alongside the typed completion. Preserve partial
I/O progress and sleep remaining-time outputs through the normal
completion fold. Preserve the continuation's restart class and
progress ceiling. Host-owner paths can use the computed restart
decision for their actual selected action. On a plain native event,
a host-side action guess (or absence of one) is not authority for the
native handler. The ring combines the forwarded restart eligibility
and its selected action at its existing handler decision. Only an
eligible interrupted call publishes a restart marker (CPL0 ordinal,
ARM checkpoint). Preserve rewind operands. Do not mark a partial
write, sleep return or multiplexing wait restartable. Replace the
soft A64 unconditional `true` at `soft_a64.rs:556` through the same
typed completion, with an independent soft A64 mutant.

The forward owner retains an interrupted-return obligation keyed to
the continuation and exact member. For native-owned events it holds
eligibility, completion/progress and the temporary-mask restore
context; the pending signal remains exclusively with the native
owner. The ring consumes this obligation on the matching return
through its existing signal checkpoint. An ingress claim can nominate
the interrupted member, but the queue owner makes the selection and
owns its dequeue. Derive the receipt from that dequeue and its
handler/terminal decision, keyed to the same checkpoint. If the
native event was already pending, consume its ring-side selection in
that same checkpoint with no synthetic ingress event. Reuse the
existing forwarded-wait mask slot protocol
(`native_process_runtime.rs:12454–12471,15136–15147`) and the current
ISA return/restart marker fields. Record operation attribution at the
resume/selection/checkpoint owners. It does not need a new wire field
on the native path. If the trace shows the existing checkpoint
cannot represent the required authority, return to Q4 before making
any ABI change.

Route that fresh selection through
`carrick-el1-linux/src/signal_delivery.rs:336–444`. Use the same
suspend-mask restoration, interrupted-wait consumption, disposition
and restart/discard decision for native selection and a transferred
fresh signal if approved. Revalidate eligibility at selection under
the signal owner's existing member/action exclusion. For a live,
eligible target, preserve the selection's process-directed claim
where applicable (verify Q3 with the oracle). Thread-directed events
stay with their exact live member; only process-directed events can
return to a surviving process's pending queue. If eligibility or
disposition changes, reevaluate using the new masks/action through
the same selection owner. For a plain readiness notification whose
signal can no longer interrupt, the existing wait owner retains the
operation for ordinary rearm/retry. Keep its progress and arguments
until the selected action or unsignalled operation commits. A wake
hint does not authorize an EINTR return.

`PendingSignalDelivery`
(`carrick-el1-linux/src/native_process_runtime.rs:1703–1716`) is
post-selection and post-restart-decision state, used when frame
construction/copy must defer. The retained arm at
`signal_delivery.rs:319–335` retries only that frame. Do not put fresh
events there. Consume/discard the forward restart marker and the
interrupted-wait state exactly once, including no-restart and nested
delivery, and keep the original saved mask through a deferred frame
copy and sigreturn.

For native-owned default-fatal delivery the ring's existing
`exit_with_signal` / `group_exit_custody` path at
`signal_delivery.rs:373–407` supplies the terminal decision; retained
CPL0 forward custody retires via §2.2, with no normal reply. When fatal
wins before forward resume admission, the shared settlement closes
the operation, hands the native ingress obligation to the existing
terminal/control path, and allows only the control entry needed to
service it from the authenticated stopped context. CPL0 uses its
existing ingress adapter (`executor/cpl0.rs` through
`carrier.rs:929–938`) and native return/terminal owner, with no
fabricated memory-wait origin. A real native owner-memory wait uses
`transfer_native_fatal` (`R/owner_wait.rs:67–77`), which requires
`NativeOwnerWaitOrigin` and a `ThreadedEngine`. Group exit, fatal
and stale retirement retain distinct causes.

### 5.3 Conditional transfer protocol and witness matrix

**L5a.0 owns the branch decision.** Its production trace must record
which native resumes have a host reservation and which use plain
`Signal`, with the exact member and queue owner. The native-only branch
uses the existing ring selection and has no new ingress acknowledgement.
If any row needs host-to-ring transfer, L5a.0 returns the trace and
proposed ABI/layout to the director under Q4 before L5a changes the
wire; L5a’s ring consumer alone owns the per-ID Installed/Refused
decision below. The ingress producer owns host escrow and acts only on
that durable decision. Until that approval, no slice may claim
that a host reservation was installed by mere publication. R6 is
required for every approved crossing; if no crossing is observed,
record R6 as unreachable with the trace and remove the crossing claim
from that slice. This resolves the conditional P0.6 owner without
assuming a reservation exists.

Only a trace-proven host-to-ring crossing needs the following
extension. Ingress carries a typed, versioned delivery record and an
exact transfer ID with the operation, member incarnation, image,
signal origin and payload. The host settle owner takes the single
reservation into escrow before publishing. Any Arc references in
readiness are observers; the escrow owner is the only claimant of
the existing `ReservedSignal::consume` CAS. At the ring, the same
registry/graph transaction as native ingress admission validates
live identity and enqueues *fresh selection custody* while publishing
a durable per-ID Installed acknowledgement. Publication or the
aggregate drain count cannot acknowledge (producer backpressure at
`R/signal_ingress_producer.rs:264–279`; admission/drain at
`native_process_runtime.rs:4193–4216,4455–4478`).

| Transfer state | Owner and effect |
|---|---|
| Escrowed, queue full | Host retains token and pin, yields through the existing backpressure path. No frame commit or duplicate publication. Cancel locally if publication has not won. |
| Published | Ring install and host withdrawal arbitrate on the same per-ID ingress control transition. The host keeps escrow until durable Installed or Refused/Withdrawn. Ring cannot act on a withdrawn event. The carrier may enter ring service to drain ingress but cannot return this operation to user mode ahead of the decision. |
| Refused or withdrawn | No ring payload survives. Exact failure acknowledgement returns disposition to escrow owner for original-source reevaluation if that source remains valid. Retire a dead target or dead group according to direction. No recycling to a new numeric TID, use of a dead source queue, or normal completion of a cancelled predecessor. |
| Installed | Ring is now the sole delivery/retirement owner, even if the host has not seen the ack. Host consumes its token once without requeue even on subsequent cancellation. A lost notification is recovered by reading the published per-ID terminal state, never by republishing or assuming failure. Ack state remains pinned until both sides retire their custody; an unresolved invariant fails closed with no duplicate delivery. |

Compare the effective wait mask (including temporary mask and
restore target), identity and action under the owning selection
transaction or use an owner-maintained eligibility stamp advanced
solely for semantic mask/action changes. Do not compare the host
`mask_generation` directly: dequeue publishes at
`kernel/objects/signal.rs:1450,1473`, signal-state publication bumps
it at `objects/thread.rs:3229–3232`, and clearing the active wait set
and temporary-mask changes publish again
(`continuation.rs:2876`, `objects/signal.rs:1174–1178`). Unchanged
eligibility survives these writes. A process-directed pending event
can remain with the live group across exec; a thread-directed event
for a thread destroyed by sibling exec retires with that member.
Eligible signals of the actual exec survivor follow its live signal
owner and post-exec disposition. Never carry the predecessor's
forward return/restart marker into the new image.

| Row | Real entry and expected result | Independent mutant |
|---|---|---|
| R0a/b | Retained read with second live sender, with/without SA_RESTART. Exact wake-to-selection receipt; handler once, later bytes on restart, or EINTR after handler. Test host-forward and #1090 pipe witnesses according to §5.1. | Restore the refusal on the proven reservation branch, or remove native selection attribution/forward handoff on the native branch. Delete restart publication and no-restart discard separately. |
| R1 | Host-backed masked multiplexing wait with temporary unblock, followed by another signal and sigreturn. Handler runs despite the persistent mask, wait returns EINTR even with SA_RESTART, persistent mask restored. | Omit temporary mask, omit saved-mask restoration, or mark multiplexing restartable. |
| R2 | Two eligible live members and a distinguishable process-directed event; verify selected waiter retains delivery while eligible. Change the actual mask and action independently while a delivery is pending. Include unchanged eligibility despite self-publications and a thread-directed event with another eligible sibling. | Drop exact member attribution, apply stale action, ignore real mask change, compare broad state revision, or redirect thread-directed custody. |
| R3 | Interrupted partial write and interrupted sleep with remaining output. Preserve bytes/offset and output, handler once, no restart. | Force EINTR over progress, erase the remaining output, or publish a restart marker over progress. |
| R4 | Default-fatal with a retained read and another live member; blocked-signal control followed by explicit unmask. Assert native terminal ownership with no forward reply, and no handler or interruption before unmask. | Reply on fatal, drop fatal ingress/control, or ignore blocked eligibility. |
| R5 | Second handler nested after first decision; a real deferred frame copy, resumed after the copy dependency releases. Check one selection, one decision and one frame per signal; no inherited restart marker. | Route fresh signal to deferred slot, re-run selection/restart on retry, or omit marker cleanup. |
| R6 | Crossing only: full ingress queue and backpressure, stale member/image, failed ack notification, cancel before and after install, sibling exec with dead targeted member and surviving process-directed pending signal. Check owner, counts, no duplicate and unaffected successor state. | Independently remove per-ID install acknowledgement, consume on publish, requeue after install, ignore withdrawal, remove each identity check, or retarget the dead member's thread-directed signal. |

For the soft zone resume path, qualify three separate rows against
`soft_a64.rs:1594–1689`: `Finished` user-return (exact resume value and
handler receipt), replaying `Custody` (original arguments, one replay
and one selection) and IPC-driving `Custody`
(`resume_ipc_operation`, exact retained progress and one handler).
If rerouted, restore the former drop behavior at each site alone and
record its own red on that production row. If native ownership makes
a host reservation impossible on a site, leave the site out of the
host-drop deletion claim. If a necessary row cannot reach a site,
hold the deletion for the lane that can witness it. R0–R6 alone do
not imply soft zone site coverage.

### 5.4 L5a(d) — exec-predecessor replay

Use real guest exec on CPL0 (KVM and soft x86), starting from the
threaded exec fixtures under `carrick-cli/tests/x86_kvm_run.rs`
(e.g. `x86_threads_vfork_exec.c` at 4587), with a sibling held in a
real retained forward. Include the identity-reuse schedule from W6:
a leader held in a retained forward while a non-leader sibling execs,
then reuses the leader’s visible TID. Assert the leader receipt drains
before the transferred binding can enter or reply, and delete the
predecessor drain and `exec_transferred` check separately. Pause
actual readiness or completion admission, publish the replacement and exercise the old wake/receipt
at the guarded boundary. Assert distinct successor image/MM and
its own entry and output, predecessor continuation/receipt retired
once, and no predecessor store, restart or signal redirected to a
dead member. Also exercise live exit drain and true pre-publication
refusal (old image still owns its operation). Drive the already
published successor through resolver, retarget and affinity refusal
arms using real venue faults or scoped failure mutations at each
production site. Assert existing fail-stop after publication, no
entry of either image through the old binding. Remove drain,
stale-image guard, publication/retarget and fail-stop checks
independently (W6). For stale-image validation, race an already-owned real
predecessor completion against publication at the last image validation
before a frame write. Pause outside the commit exclusion. Drive only a
schedule reachable with the real exec invalidation rules, including a
switch-out if required. The old owner carries the refusal to retirement.
Also use the real leaf completion entry with a mismatched active MM
as an independent effect-free negative (§4.2). If the drain invariably
wins before any stale proof can reach an additional guard, do not claim
that extra check is witnessed by the exec row. Prove image refusal at
the actual reachable boundary and omit a redundant, unwitnessed guard.

Soft A64 refuses exec retarget at
`R/executor/carrier/soft_a64.rs:2893–2899` on the inventoried head.
Use its refusal/no-replacement and ordinary succession controls
here. A live ARM successor row belongs to L6b when the existing
exec capability is wired; if that capability has landed by L5a,
run the same real replacement there before claiming it.

## 6. Director answers after review

| Q | Disposition |
|---|---|
| Q1 | Keep one settlement owner. Incorporate the OwnerWait decision into the parked operation. The wait sources keep their own event and cancellation gates (§2.4). |
| Q2 | Amend. The zone claim proof covers zone handback only. Prove the existing host continuation registration and scheduler handoff as well, including Preparing and Ready, before relying on either edge. Drop WakeLatch. A gap is fixed at its current gate (W1/W2). |
| Q3 | Amend. The eligible selected member remains the target subject to the oracle. Revalidate real eligibility and current disposition at the owning boundary. Thread direction, dead-member retirement and exec survivor rules govern any requeue. A broad signal-state revision is unsuitable (§5). |
| Q4 | Withdraw unconditional ABI approval. The native producer can wake with plain Signal and no host reservation. Require the L5a.0 trace and a fresh director decision before any host-to-ring reservation ABI. If proven necessary, use the typed record and settlement protocol with literal layout checks on both images. |
| Q5 | Settled. L2c/#3961 and design-R/#3965 both land. Keep both admission layers. |
| Q6 | Condition met. Include both dispatcher mutex scopes and both physical custody scopes in L4b, with distinct initial and resumed progress rows. |
| Q7 | Settled. L4d waits for #3965, then deletes the interim by authenticating ring release before projecting the stop. |
| Q8 | Settled. Keep the Loom bound. Use shard C when headroom requires it, at the slices that add the models. |
| Q9 | Settled. Move one neutral ticket holder into HAL in L4c and delete both originals with their tests ported. |

## 7. Evidence status and backend reach

This revision is a design snapshot. Source paths are read at L1
`ababd53e54` or the annotated #3965 head. Proposed rows and
mutants are implementation acceptance, with outcomes to record
from production. In particular R0's reachability and red require
the trace. The earlier executor census result is a baseline,
not evidence for the proposed implementation.

L4 and L5a target KVM x86, soft x86 and soft A64 through the
shared runtime and ring owners, with the exec capability boundary
above. HVF's persistent lane joins in L7b. KVM ARM, bhyve and
NVMM thin loops remain L9a/L9b work. No production code, layout,
contract, test, gate or workload changes in this PR.
