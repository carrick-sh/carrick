# Executor L4 and L5a: the stop envelope, one service dispatcher, park, and reserved-signal delivery on resume

Status: **design only**, no production code. Part of #3980 (L4) and the
L5a layer of program #3948. It implements design v2 (#3948 comment
7647384054) §B and the §C L4 and L5a sections against L1's interface
(PR #3959, `work/3951-forward-lowering` at `ababd53e54`), so both layers
can start the moment the ARM and x86 sub-stacks join.

Carrick is experimental. Coverage is partial (`SupportLevel::BringUp`)
and there has been no adversarial security review. Nothing here claims
more than its witnesses will show.

**Clean room.** Everything here comes from this repository, the Linux man
pages (`signal(7)`, `sigaction(2)`, `ppoll(2)`, `pselect(2)`) and the Docker
oracle. No GPL, LGPL or other copyleft source was read. Briefs cut from
this document must repeat that.

**What binds this document.**
- Design v2 §B.1 (three machines, one scheduler authority), §B.2 (trait
  boundary) and §B.3 (code placement), unchanged except where §2 says so.
- The director's L1 scope ruling on #3959. Wake-before-park, wake versus
  fatal cancellation, and a kick between arm and probe moved to L4.
  Exec-predecessor replay moved to L5a. Idle root exit moved to #3958.
- #3980's delete-at-L4 list: `seat::RingLeaderHome` (#3965, recorded in
  #3948 comment 7657613665), and the physical custody lock held across
  the stdout writer in `ProductionCpuLease::capture_forward` (#3884).

## 0. Decisions in one place

| # | Decision | Alternative not taken | Reversible? |
|---|---|---|---|
| D1 | L4 lands as four stacked PRs (L4a op machine, L4b CPL0 leaf and receipts, L4c soft A64 leaf and dispatcher, L4d `MaintenanceRoot`), collapsed through `gh stack` | one large PR. Too big to review against the P0 checklist in one round | yes |
| D2 | The parked-operation machine lives in `carrick-sched-core::seat::op`, beside L1's `seat::step`. It reuses `refusal::ReleaseTicket`/`Rerun` and moves `OwnerWait::settle` into it | a new `carrick-exec-core` crate. v2 §B.3 defers that until an alloc-free consumer exists outside the runtime | yes |
| D3 | `CrossingReceipt` is CPL0's `ProductionForwardFrame` sealed, given a generation, and made must-consume. It is not a new token beside it | a separate receipt that wraps the frame. That would be a second token for one crossing | yes, before L7b |
| D4 | The #3884 lock is removed by splitting capture (under custody) from service (under a stopped-MM lease), not by catching the panic | `catch_unwind` around the writer. That fences nothing a non-poisoning lock already released (#3884 PR text) | yes |
| D5 | L5a hands the `ReservedSignal` to the ring's existing signal-delivery owner. It adds no delivery code and keeps today's requeue as the stale-action fallback | deliver from the host side as HVF does (`R/signal.rs:1490`). That would make the carrier lanes a third delivery path | **no**: guest-visible (Q3) |
| D6 | `StoppedSubject` gains `Child` and `MaintenanceRoot` in place. L1's two-arm enum moves to `carrick-hal::carrier::stop` | a second subject enum for the envelope | yes |
| D7 | `StopEnvelope::pending` is `Option<I::PendingService>`. Soft A64 keeps `RetainedNativeService`, CPL0 keeps its `Pending*` structs, and both share the `ServiceTicket` core | move `RetainedNativeService` out of `carrick-aarch64` into a neutral crate so that CPL0 uses it too. That move is larger than L4, and the CPL0 structs carry data the ARM one does not (Q9) | yes |

## 1. Existing-mechanism inventory

Read at L1's head `ababd53e54` (PR #3959, branch
`work/3951-forward-lowering`). That head is L1 on top of `main`
`5cb5df79f`. Since then, `main` has moved to `c597b51e8`, which adds the
L0 executor census (§1.5) and the soft-CPU census. Among those 26 commits,
only two touch inventoried files, and only above the rows: one line in
`carrick-softcpu-aarch64/src/dispatch.rs` (P13) and 28 lines in
`carrick-vmm-soft/src/backend.rs` (C19, and P13's `:303–326`). Every
`path:line` below is still read at `ababd53e54`.
Rows marked **P** are read at #3965's head `66ae00f9e6`, which stacks on L1.
Paths are under `crates/`; `R` is `carrick-runtime/src/vcpu_loop`. Every
row was read for this document. The bodies not read in full are listed in
§7; the one inside an inventory row is marked *unverified*.

Each row ends in one verdict: **kept** (it is the shared path), **moved**
(into the named shared type; the original is deleted in the same PR),
**deleted** (named layer), or **mechanics** (stays below `IsaLeaf`).

### 1.0 Top-level run loops

| Backend | Loop | Path to the stop |
|---|---|---|
| shared pool worker | `R/executor.rs:430` `run_executor_loop` (worker `:81`) | `run_until_boundary` `:744`; `ExecutorExit` match `:1534–1621`; idle `next_runnable` `:1801` |
| KVM x86 and soft x86 (CPL0) | `carrick-runtime/src/prepare.rs:1085` → `:904` → `:939` | `CarrierExecutor::run_loaded_lane` `R/executor/carrier.rs:906–989`, `run_idle_lane` `:992–1013` |
| soft A64 (pool, production) | `R/executor/carrier/soft_a64.rs:2953` `run_soft_a64_root` → `:3177` | same `CarrierExecutor` |
| soft A64 (`run_single_process`, tests only) | `carrick-softcpu-aarch64-host/src/runner.rs:2369` | `SoftRootLane::service_stop` `:2623–2860` (retired by L9a) |
| HVF (persistent) | `R/wait_wake.rs:817`, from `R/binding.rs:7232` | `R/executor/backend.rs:1579` `run_until_boundary`, `:2099` `wait_in_guest` |
| HVF (legacy threaded) | `carrick-runtime/src/runtime.rs:2183` → `R/threaded_loop.rs:223` | *unverified* internals |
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
| C12 | `IdleStop` → `GuestIdleExit` remap; duplicated `GuestIdleExit` match | `R/executor/carrier.rs:1005–1012`; `R/executor.rs:1853–1866` and `:1909–1921` | all pool backends | each other | **Deleted**: the envelope's `venue: IdlePeer` + `ExecutionStop` is the one shape; one match |
| C13 | `CarrierSeat`, `IsaTaskBinding`, `Lane` | `R/executor/carrier.rs:100`, `:189`, `:705` | CPL0, soft A64 | — | **Kept**; `CarrierSeat::Stopped` becomes `StopEnvelope<I>` |
| C14 | `CarrierCpu`, `ArmedKick::run`, `VcpuExit` | `carrick-hal/src/carrier.rs:469`, `:400–454`; `carrick-hal/src/hypervisor.rs:42` | all carrier seats | `Aarch64Exit` `carrick-aarch64/src/vmm.rs:125`, `X86Exit` `carrick-x86/src/vmm.rs:144` | **Mechanics** |
| C15 | ARM exit lowering `run_to_next_syscall` | `carrick-aarch64/src/engine.rs:2567`, `:5198–5282` | HVF, KVM ARM, soft A64 | x86 `carrick-x86/src/engine.rs:1119` | **Mechanics** (already one per ISA) |
| C16 | HVF stop handler `poll_with_engine`, `route_outcome` | `R/binding.rs:4584`, `:5387–5530`, `:3596`; executor `R/executor/backend.rs:268`, `:1579–1620`, `:2099–2215` | HVF | C10 | **Deleted at L7b**, not here |
| C17 | Native-service tickets | `carrick-core-abi/src/service.rs:2166` `ServiceTicket`; `carrick-aarch64/src/persistent.rs:434` `RetainedNativeService`, `supply_fault` `:706–724`; CPL0 `carrick-x86-cpl0-host/src/cpl0_native_service.rs:24–57`, `:284`; HVF `carrick-vmm-hvf/src/metadata_grant/native_service.rs:106` | all | three wrappers | The shared core is `ServiceTicket` (`carrick-core-abi`), which every leaf can name. `pending` is `I::PendingService`: `RetainedNativeService` for soft A64 (**kept**), the CPL0 `Pending*` structs for CPL0 (**kept**, re-typed as `Cpl0Leaf::PendingService` at L4b), HVF's at L7b. They are not merged at L4: `carrick-hal` cannot name a `carrick-aarch64` type, and `carrick-x86-cpl0-host` does not depend on `carrick-aarch64` (D7, Q9) |
| C18 | Root fork-seed service | `cpl0_boot.rs:7198` | KVM x86, soft x86 | HVF `metadata_grant.rs:2388` | Kept on CPL0 as a `NeutralOp::ForkStock` arm; HVF twin is L6a/L7b's |
| C19 | Soft x86 exit mapping, written twice | `carrick-vmm-soft/src/backend.rs:155–192` and `carrier.rs:1071–1094` | soft x86 | each other | **Mechanics**; the duplicate is a `follow-up`, outside L4's fence |
| C20 | CPL0 forward token `ProductionForwardFrame` | `cpl0_boot.rs:6178–6190`; minted `:7050–7103`; consumed `complete_forward` `:7105–7160` | KVM x86, soft x86 | soft A64 ticket, HVF mailbox frame | **Moved** into `CrossingReceipt<Cpl0Leaf>` (§2.3) |
| C21 | Seal pattern | `carrick-aarch64/src/carrier_custody.rs:27–50`, `CarrierCustodyBrand` `:195–197`; `mod sealed` in `carrick-x86-cpl0-host/src/carrier_cpu.rs:90` and `carrick-hal/src/carrier.rs:20` | — | — | **Kept**: the receipt's `I::Seal` uses this pattern |

### 1.2 Parking, wake and cancellation

Path roots: `R` = `crates/carrick-runtime/src/vcpu_loop`. Lines at L1 head
`ababd53e54` unless marked P (#3965 head `66ae00f9e6`).

| Row | Mechanism | path:line | Backends | L4 verdict |
|---|---|---|---|---|
| P1 | Linear release ticket, `Rerun{Now, Park}` on an enrolment race, `park_and_rerun` | `carrick-sched-core/src/refusal.rs:29`, `:77`, `:108–193` | all (through owners) | **Kept, reused**: O2/O3 enter through it. Not a second park primitive |
| P2 | `OwnerWait::settle`: cancel sampled, readiness, dependency dropped, cancel sampled again | `R/owner_wait.rs:36–53` | HVF, soft A64 | **Moved** into `op_step` O6/O7; the function stays as the caller |
| P3 | `transfer_native_fatal` | `R/owner_wait.rs:67`; callers HVF `R/binding.rs:4438`, soft A64 `soft_a64.rs:1767` | HVF, soft A64 | Kept; it is the O5 action for `NativeFatal` |
| P4 | `OwnerWaitCancellation {NativeFatal, GroupExit, Carrier}`, `owner_wait_cancellation` | `carrick-kernel/src/kernel/continuation/readiness.rs:1034`, `:1040` | all | Folded into `CancelReason` (one enum, §2.4) |
| P5 | Single-carrier owner-memory wait: arm, `park_host`, `thread::park` loop, disarm | `carrick-kernel/src/dispatch/carrier_loop.rs:626–706`; rerun `:712–728`; twin `resolve_host_first_touch_with_owner_wait` `:736` | single carrier, first touch | Replaced by L3a's ticket; L4a makes it an op-machine consumer. The `thread::park` loop is **deleted** at L3a, not kept beside the op machine |
| P6 | Retained forward: `block_forward`, `RetainedForwardSlot`, `block_bound_forward` | `R/executor/carrier/forward.rs:573–643`, `:747`; callers `R/executor/cpl0.rs:728`, soft A64 | CPL0, soft A64 | Kept; slot type becomes `RetainedForwardSlot<CrossingReceipt<I>, _>` |
| P7 | `resume_retained_forward` | `forward.rs:789–873`; callers `cpl0.rs:1065/1080`, `soft_a64.rs:2570/2639` | CPL0, soft A64 | Kept; enters `Resumable -Load-> Live` (O8/O9) |
| P8 | Continuation registration before settlement | `R/executor.rs:1543–1578` (`prepare_registration` :1547, `settle_blocked_continuation` :1573) | all executor backends | Kept: it is O1's "publish before giving up ownership" |
| P9 | HVF persistent continuation resume | `R/mod.rs:1556`; `R/binding.rs:5105–5113`, `:210–235` | HVF | Untouched by L4/L5a; deleted at L7b |
| P10 | Zone park and handback | `carrier_loop.rs:1027–1052` (`settle_zone_exit`); `R/zone.rs:929`, `:1113–1157`, `:1166`, `:1232`, `:1256`, `:1357`, `:1387`; soft A64 twins `carrick-softcpu-aarch64-host/src/runner.rs:498`, `:602`, `soft_a64.rs:1302`, `:1578` | HVF, soft A64; CPL0 after L3b/L3c | Kept as `ZoneVenue` (v2 §B.2); not an op-machine path: a zone-parked record is a ring object, not a host operation |
| P11 | Idle arm, probe, wait, disarm | `R/executor.rs:1827–1866` (physical), `:1876–1921` (zone), `:1939` (idle root exit) | all executor backends | Kept: L1 `Idle{Armed}`; model W3 covers its kick ordering |
| P12 | `ArmedKick` arm CAS and `SeqCst` fence, `KickCustody` | `carrick-hal/src/carrier.rs:351`, `:400–454` | all `CarrierCpu` | Kept; W3 drives it |
| P13 | Kick mechanics per backend | HVF `carrick-vmm-hvf/src/vcpu_kick.rs:32–49` (1 ms re-kick `:657–692`); KVM `carrick-vmm-kvm/src/kvm_kicker.rs:35`, `carrier_cpu.rs:99–110`; CPL0 `carrick-x86-cpl0-host/src/carrier_cpu.rs:214–223`, `cpl0_boot.rs:12827`; soft x86 `carrick-vmm-soft/src/backend.rs:35–43`, `:303–326`; soft A64 `carrick-softcpu-aarch64/src/dispatch.rs:48–53`, `carrick-softcpu-aarch64-host/src/facade.rs:2207–2245`, `:3337–3356`; bhyve `carrick-vmm-bhyve/src/bhyve_kicker.rs:24–36`; NVMM `carrick-vmm-nvmm/src/nvmm_kicker.rs:29` | per backend | Mechanics: stay below `IsaLeaf`. The HVF re-kick is L7b's |
| P14 | Admission Busy → `Custody::Poisoned` | `carrick-x86-cpl0-host/src/carrier_cpu.rs:930–938`; `cpl0_boot.rs:12841–12851` | KVM x86, soft x86 | L2c's. #3965 (P) already returns Busy without poisoning (`P/…/carrier_cpu.rs:933–938`) and parks the entry through `EntryReleaseSource`/`DeferEntry` (`P/…/executor/carrier.rs:116–123`, `:1025–1030`). L4a consumes whichever lands; it adds no third entry wait |
| P15 | `seat::RingLeaderHome` and the home-record fallback | P: `carrick-sched-core/src/seat.rs:217–240`; `carrick-el1-linux/src/lifecycle.rs:1379`, `:1392` (used `:909/:917`, `:925/:934`); `carrick-core/src/entry.rs:476–487`; `carrick-core/src/terminal.rs:1423/1441`; `carrick-personality-linux/src/lifecycle.rs:1933` | KVM x86, soft x86 | **Deleted at L4d** |
| P16 | Seat transition kernel and its two Loom models | `carrick-sched-core/src/seat.rs:160–194`; `seat/tests.rs:255`, `:333` | none yet (no production caller) | Extended (`seat/op.rs`); the first production caller arrives in L4a |

bhyve and NVMM have no park or resume path beyond the kick (P13): their
legacy `run_elf` engines do not use the executor. They are L9a/L9b's.

### 1.3 Resume-time signal delivery

| Row | Mechanism | path:line | Backends | L5a verdict |
|---|---|---|---|---|
| S1 | `route_resume_effects`: unconditional `Refuse(EINTR)` on a reserved signal | `ResumeEffect` `forward.rs:877–881`, `route_resume_effects` `:883–892`; used `:804–811` | CPL0, soft A64 | **Rewritten** (§5.3) |
| S2 | `restart_interrupted` (applies `RestartDecision` only on `Continue`) | `R/executor/carrier.rs:689–701` | CPL0, soft A64 | Kept; now also applied on the deliver arm |
| S3 | `ReservedSignal` with exact action, generations, masks; `Drop` requeues unless `consume`d | `carrick-kernel/src/kernel/continuation/readiness.rs:90–130`, `:262`; `requeue_reserved` `kernel/objects/signal.rs:1521` | all | Kept; L5a consumes it instead of dropping it |
| S4 | Soft A64 zone resume: reservation taken (`soft_a64.rs:1594`), then dropped to requeue on the `Finished` arm (`:1635`), the replaying-custody arm (`:1656`), and at scope end after `resume_ipc_operation(.., reserved.as_ref(), ..)` (`:1689`) | as listed | soft A64 | Rerouted to the same deliver arm |
| S5 | ARM `zone_wait_return`: `Handback::Signal` → EINTR | `R/executor/carrier/aarch64.rs:31` | soft A64 | Kept: a zone wait's EINTR is the ring's, restart decided by S7 |
| S6 | CPL0 `complete_forward` publishes the interrupted ordinal on EINTR | `carrick-x86-cpl0-host/src/cpl0_boot.rs:7143–7153`; `carrick-el1-abi/src/lib.rs:1867/1874` | KVM x86, soft x86 | Kept: it is the x86 restart marker the deliver arm writes |
| S7 | **Ring signal-delivery owner, both ISAs**: `deliver_signal_on_syscall_return`, retained `PendingSignalDelivery`, `restart_forwarded` | `carrick-el1-linux/src/signal_delivery.rs:150–174`, `:273`, `:318–354`; ARM `arm_signal.rs:126`, `:166–190`; x86 `carrick-x86-cpl0/src/linux_personality.rs:513–533`; x86 call sites `carrick-x86-cpl0/src/native_execution.rs:193`, `:307` | ARM EL1 (soft A64, HVF HVPatch ring), x86 CPL0 | **The one owner** L5a routes to |
| S8 | Soft A64 forward completion → `complete_native_signal_return(value, true)` | `soft_a64.rs:539`, `:556`; `carrick-softcpu-aarch64-host/src/facade.rs:3173`; `carrick-hal/src/threaded.rs:3310` | soft A64 | The constant `true` becomes the continuation's `RestartDecision` |
| S9 | **HVF twin**: `resume_persistent_continuation` stores restart and reservation; `service_signals_threaded` delivers through host-side `deliver_reserved_signal_with_restart` | `R/mod.rs:1556`, `:1617–1619`, `:2773`, `:2788`, `:2804–2812`; `R/signal.rs:1447–1520`, `:1622–1634`; `R/binding.rs:3616`, `:3783`; `R/zone.rs:1551`, `:1704`; `R/exec.rs:3138` | HVF | Untouched; **deleted at L7b** when HVF joins the carrier lane |
| S10 | Legacy engine frame writers | `carrick-hal/src/sigframe.rs:83`; `carrick-hal/src/x8664_arch.rs:413`, `:460–464`; `carrick-aarch64/src/engine.rs:5478`; `carrick-x86/src/engine.rs:1374` | HVF engine, legacy x86 | Mechanics; untouched |
| S11 | Conformance contract and rows | `conformance-contracts/contracts/el1-signal-delivery-owner.toml:86`, bindings `:95–156`; `carrick-cli/tests/x86_kvm_run.rs:9498`, `:9531`, `:9013`; `carrick-vmm-kvm/tests/cpl0_initial_mm.rs:4567` | x86 only on the CLI | L5a binds its new rows here; no ARM CLI row exists yet |
| S12 | Exec predecessor custody | `R/executor.rs:347–392` (`retarget_exec_replacement`); `carrick-kernel/src/kernel/scheduler.rs:5211`; `R/executor/carrier.rs:355`, `:1068–1095`; `R/executor/cpl0.rs:1317`; `soft_a64.rs:2893` (refuses); `carrick-hal/src/exec_owner.rs:353`, `:392–400`, `:886–901`; `carrick-hal/src/fork_stock.rs:1025–1235` | CPL0; soft A64 refuses exec today | Model W6 (L5a); the soft A64 retarget is L6b |

### 1.4 Locks held across a wait, a callback or host I/O

| Row | Lock | Held across | path:line | L4 verdict |
|---|---|---|---|---|
| K1 | CPL0 physical custody (`Arc<Mutex<Cpl0HostCustody>>`, shared by every CPU, `cpl0_boot.rs:6145`) | the forward callback, which runs dispatch and the embedder's stdout writer (`R/executor/cpl0.rs:528` → `carrick-kernel/src/dispatch/mod.rs:3158` → `dispatch/fs.rs:2041`, `:2062`, `:2073`) | lock `cpl0_boot.rs:7058`, callback `:7081`, implicit unlock `:7103` | **Deleted at L4b** (the #3884 lock; §4.2) |
| K2 | same custody lock | the resumed forward's dispatch and readiness hook | `cpl0_boot.rs:7173` across `:7192` | **Deleted at L4b** |
| K3 | carrier dispatcher mutex | dispatch and the writer, on capture and on resume | `R/executor/cpl0.rs:466`–`:716`; `forward.rs:813`–`:855`/`:860` | Narrowed at L4b if witness (ii) names it; otherwise a `follow-up` |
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
| `RingLeaderHome`, the `leader` parameters, the home-record fallback | P: `seat.rs:217–240`; `carrick-core/src/entry.rs:476–487`; `terminal.rs:1423`, `:1441`; `carrick-el1-linux/src/lifecycle.rs:1379–1405`; `carrick-personality-linux/src/lifecycle.rs:1931–1933` | L4d | `StoppedSubject::MaintenanceRoot` |
| The `thread::park` loop in the single-carrier owner wait | `carrier_loop.rs:690–692` | L3a (consumed by L4a) | op machine `Parked` |
| Unconditional `Refuse(EINTR)` and the drop-to-requeue on resume | `forward.rs:883–892`; `soft_a64.rs:1635`, `:1656`, `:1689` (taken at `:1594`) | L5a.1 | `Completion::DeliverSignal` into the ring owner |
| `complete_native_signal_return(value, true)` constant | `soft_a64.rs:556` | L5a.1 | the continuation's `RestartDecision` |

**Deliberately not deleted here** (each has a named later owner):
HVF's `HvpatchPersistentExecutor`, `poll_with_engine`, `route_outcome` and
the host-side delivery twin `service_signals_threaded` (L7b); soft A64's
`SoftRootLane` (L9a); the thin `run_elf` loops and `X86EngineCore` (L9b);
soft x86's doubled exit mapping (C19, a `follow-up` outside both fences);
the CPL0 `Pending*` native-service structs (`cpl0_native_service.rs:24–57`),
which become `Cpl0Leaf::PendingService` unchanged (D7, Q9).

**Authority and neutral debt.** L4 adds no dependency from a neutral
crate to `carrick-personality-linux`. `carrick-hal::carrier::stop` names no
Linux type: `NeutralOp` arms are carrier facts, and the Linux lowering
stays in `carrick-runtime`. Each slice runs `just xtask authority-debt
--source-only` and `just xtask neutral-debt`. Both must be flat or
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
  `compile_fail` doctest in §4.3 keeps it there. In the same move,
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

## 2. The types

All types below live in shared crates. The per-ISA leaves implement two
traits (`IsaLeaf`, `ParkedContextCodec`) and nothing else. Names follow
design v2 §B.2; where this design narrows or corrects v2 it says so.

### 2.1 Where each type lives

| Type | Crate and module | Why there |
|---|---|---|
| `OpPhase`, `OpInput`, `OpAction`, `op_step` | `carrick-sched-core::seat::op` (new submodule of L1's `seat`) | `no_std`, alloc-free, beside L1's `SeatPhase`/`step`, so one Loom selection covers both machines |
| `ParkCursor`, `WakeLatch` (the atomic half of the op machine) | `carrick-sched-core::seat::op` | the only state touched by a waker thread; must be modelled under Loom |
| `StopEnvelope<I>`, `EntryVenue<I>`, `ZoneObligation`, `ExecutionStop<I>`, `NeutralOp` | `carrick-hal::carrier::stop` (new module) | every backend crate already depends on `carrick-hal`; no new edge |
| `CrossingReceipt<I>`, `FaultReceipt<I>`, `TransportReceipt<I>` | `carrick-hal::carrier::stop` | constructed only through `IsaLeaf::Seal` |
| `IsaLeaf`, `FrameView`, `Completion` | `carrick-hal::isa` (new module) | v2 §B.2 |
| `ServiceDispatcher` and the role owners | `carrick-runtime/src/vcpu_loop/executor/service/` | the Linux lowering stays in the runtime (v2 §B.3) |

No type is added to `carrick-personality-linux`, and no neutral crate gains
an edge to it (AGENTS.md "Personality split"; `just xtask neutral-debt`
must not rise).

### 2.2 `StopEnvelope`: five separate parts

```rust
// carrick-hal::carrier::stop
#[must_use = "a stop envelope is settled exactly once by the service dispatcher"]
pub struct StopEnvelope<I: IsaLeaf> {
    pub venue: EntryVenue<I>,
    pub subject: StoppedSubject,
    pub zone: ZoneObligation,
    pub execution: ExecutionStop<I>,
    pub pending: Option<I::PendingService>,
}

/// Which seat phase produced the stop. Mirrors L1's `SeatPhase`: a
/// `Loaded` venue exists only for a seat that went `Armed -run-> Stopped`,
/// an `IdlePeer` only for `IdleInGuest -IdleStop-> IdleSettling`.
pub enum EntryVenue<I: IsaLeaf> {
    Loaded { lease: I::LeaseProof },       // thread, generation, task
    IdlePeer { slot: SlotProof },          // physical peer slot, no task lease
    MaintenanceRoot { lease: I::LeaseProof },
}

/// Whose state the stopped CPU holds (v2 §B.1 stopped-subject machine).
/// Extends L1's two-arm `forward::StoppedSubject {Leader, Member}`; that
/// enum moves here and gains the two arms below. It is not a second type.
pub enum StoppedSubject {
    LeaseLeader,
    Member { record: RecordId },
    Child { binding: ChildBindingId },
    /// The loaded lease runs ring work as the process's carrier after its
    /// leader's raw exit. Replaces #3965's `RingLeaderHome::Vacate`.
    MaintenanceRoot,
}

/// What the zone owner must settle before the seat loads again.
pub enum ZoneObligation {
    /// Proven: this venue has no zone slot (soft A64 loaded lane).
    Absent(AuthenticatedAbsent),
    /// A physical peer whose slot was not exposed by this stop (CPL0).
    Unexposed(PeerPending),
    /// A switched record is retained on this slot; settle it first.
    Settle(SlotProof),
}

/// The execution half. At most one receipt; a stop with none is `Kick`,
/// `Halt` or `None`.
pub enum ExecutionStop<I: IsaLeaf> {
    Crossing(CrossingReceipt<I>),
    Fault(FaultReceipt<I>),
    Kick { owed: OwedKick },
    Halt { boundary: HaltBoundary },
    Op(NeutralOp, TransportReceipt<I>),
    None,
}
```

Rules:

1. **Every part is decided by the decoder, never re-derived by a service.**
   Today the subject is re-derived three times on CPL0 (capture, completion,
   terminal) and twice on soft A64. After L4 it is decided once in
   `IsaLeaf::decode` and carried.
2. **The parts are independent.** An idle peer can stop with
   `ZoneObligation::Settle` *and* `ExecutionStop::Op(HostFile, ..)`; the
   flat `IsaExitService` sum today has to pick one (§1.1 rows C3 and C12).
3. **`pending` is the existing ticket, typed by the leaf.** Each leaf binds
   `IsaLeaf::PendingService` to the ticket holder it already has.
   - Soft A64 binds `RetainedNativeService<P, R>`
     (`carrick-aarch64/src/persistent.rs:434`).
   - CPL0 binds its `Pending*` structs (`cpl0_native_service.rs:24–57`).

   Both hold the one shared `carrick_core_abi::service::ServiceTicket`.
   No wrapper is added. The two are not merged at L4: `carrick-hal`
   cannot name a `carrick-aarch64` type, because the dependency runs the
   other way, and the CPL0 structs carry per-operation data (the exec
   receipt, the manifest, the grant window). See D7 and Q9.
4. **`HaltBoundary`** is `IdleBoundary` (a legitimate idle `hlt`/`wfi`) or
   `LoadedOffRoot` (a loaded seat whose subject is not `LeaseLeader`).
   Witness L4(c): neither may save the stopped state as the leader's, and
   an owed kick survives both.

### 2.3 `CrossingReceipt`: sealed, non-Clone, consumed once

```rust
// carrick-hal::carrier::stop
pub struct CrossingReceipt<I: IsaLeaf> {
    task: I::TaskId,
    generation: ExecutionGeneration,
    lane: LaneId,
    mm: AuthenticatedMm,
    subject: StoppedSubject,
    frame: I::RetainedFrame,   // CPL0: today's `NativeFrame` copy + address
    _seal: I::Seal,
}
// No derive: not Clone, not Copy, not Default. No public constructor.
// Fields private. `Drop` without `consume` is a broken invariant, exactly as
// `refusal::ReleaseTicket` does it today (assert unless already panicking).

impl<I: IsaLeaf> CrossingReceipt<I> {
    pub fn frame(&self) -> I::FrameView<'_>;     // borrowed, no allocation
    pub fn subject(&self) -> StoppedSubject;     // Copy projection
    pub fn task(&self) -> I::TaskId;
    // Deliberately absent: any `fn generation()`/`fn mm()` getter that
    // would let a caller build a matching forgery; validation is internal.
}

/// Only the leaf constructs one, through its carrier-private `Seal`
/// (the `carrier_custody.rs` `O::Seal` pattern, #3503). A blanket or open
/// brand does not seal.
pub trait ReceiptMint<I: IsaLeaf> {
    fn mint(seal: I::Seal, parts: ReceiptParts<I>) -> CrossingReceipt<I>;
}

/// Consume. The only path to a completion; the leaf's `complete` takes the
/// receipt by value.
pub enum ReceiptRefusal { StaleGeneration, WrongLane, WrongMm, WrongTask }
```

**Validation order in `IsaLeaf::complete`** (each is a deletion mutant, §4):

1. `task` equals the seat's loaded task (today CPL0 `complete_forward`
   checks `token.task != task`, `cpl0_boot.rs:7111`);
2. `lane` equals the completing seat's slot (today `physical_slot() !=
   Some(token.slot)`, same line);
3. `mm` equals the current authenticated MM binding *and* context (today
   `cpl0_boot.rs:7125–7130`);
4. `generation` equals the task's current execution generation. **This is
   new on CPL0**: today the frame carries no generation, so an exec that
   reuses the same binding id (`replace_exec`, `forward.rs:981`) is caught
   only by the MM context comparison. L5a's exec-predecessor replay model
   (§3.4) is the witness that the generation check is the one that refuses.

A refused completion returns the receipt to the caller inside the refusal
(`Err((ReceiptRefusal, CrossingReceipt<I>))`), so a refusal never drops the
token and the seat state is unchanged. The negative witnesses assert both.

**What the receipt replaces.** CPL0's `ProductionForwardFrame`
(`cpl0_boot.rs:6178`) becomes `I::RetainedFrame` inside the receipt; it is
already non-Clone, so the change is the seal, the generation and the
must-consume drop. Soft A64's `SoftZoneExit` service ticket and HVF's
mailbox frame become the same receipt in their leaves (HVF at L7b). L1's
`RetainedForward<F, H>` (`forward.rs:573`) keeps its shape with
`F = CrossingReceipt<I>`: the slot already refuses a second retain.

**Compile-fail doctests** pinned at L4: construct (`E0451`/`E0599`),
`.clone()` (`E0599`), use after `complete` (`E0382`), and a foreign
`ReceiptMint` impl with a public seal (`E0277`/`E0603`).

### 2.4 The parked-operation machine

L1's `SeatPhase` has one parking-related transition, `Stopped -Settle(HandOff)-> Releasing -Published-> Idle`. The operation itself, once off the seat, has its own machine. It is owned by the **operation owner** (the scheduler's continuation queue, or the native owner for an owner-memory wait) and never by the seat.

```
           (on seat)
             Live
              │ Busy / blocked: seat publishes, guards dropped
              ▼
           Handoff{op, source, observed_rev}
     ┌────────┼───────────────────────────────┐
     │ enrol on source, then ONE atomic re-probe of rev
     │        │                               │
     │ rev changed (wake-before-park)    rev unchanged
     │        ▼                               ▼
     │   Rerun::Now(op) ──► Resumable    Parked{receipt, origin, cursor, pin}
     │                                    │          │            │
     │                          release(rev')    cancel(reason)  kick(seat)
     │                                    ▼          ▼            │ (no effect on op;
     │                               Resumable   Cancelled        │  seat-level only)
     │                                    │          │
     │                cancel after ready: │          │
     │                re-sampled after    │          │
     │                dependency drop ────┼──► Cancelled
     │                                    │          │
     │                 load: revalidate   ▼          ▼
     │                 op id, MM, gen   Live      Retired (custody retired once,
     │                 (exec ⇒ new gen      │        wake subscription discharged)
     │                  allowed only via    ▼
     │                  ExecSuccessor)   (on seat; receipt completes)
     └──── any: broken invariant ──► Dead (the op's seat is not involved)
```

**Phases** (`OpPhase`, `Copy`, `no_std`):
`Live`, `Handoff`, `Parked`, `Resumable`, `Cancelled`, `Retired`, `Dead`.

**Inputs** (`OpInput`): `Block`, `EnrolUnchanged`, `EnrolChanged`,
`Release`, `Cancel(CancelReason)`, `ReadyCancelResample(bool)`, `Load(LoadCheck)`,
`Complete`, `Reap`, `BrokenInvariant`. `CancelReason` is
`refusal::CancelReason` extended with `NativeFatal` and `GroupExit` (the two
`OwnerWaitCancellation` arms); it is not a second enum.

**Transitions and their one owner each:**

| # | From | Input | To | Action | Owner |
|---|---|---|---|---|---|
| O1 | Live | Block | Handoff | `PublishContinuation` (before the seat drops scheduler ownership) | seat (`Stopped -Settle(HandOff)`) |
| O2 | Handoff | EnrolUnchanged | Parked | `ReleaseSeat` (L1 `Published`) | operation owner, through `ReleaseTicket::park_and_rerun` |
| O3 | Handoff | EnrolChanged | Resumable | `RerunNow` (no park; seat may still release) | operation owner (`Rerun::Now`) |
| O4 | Parked | Release | Resumable | `Wake(seat queue)` | release source |
| O5 | Parked | Cancel(r) | Cancelled | `Wake` with cancel | cancelling owner (signal/exit) |
| O6 | Resumable | ReadyCancelResample(true) | Cancelled | — | `OwnerWait::settle` (second sample, `owner_wait.rs` after `drop(dependency)`) |
| O7 | Resumable | ReadyCancelResample(false) | Resumable | — | same |
| O8 | Resumable | Load(ok) | Live | `CompleteReceipt` on the new seat | lane (`Grant -> Loading`) |
| O9 | Resumable | Load(stale) | Cancelled | `Superseded` | lane |
| O10 | Cancelled | Reap | Retired | `RetireCustody` (exactly once) | operation owner |
| O11 | Live | Complete | Retired | consume receipt | seat |
| O12 | Handoff/Parked | Cancel(r) racing Release | first linearised wins | — | the source's atomic `WakeLatch` |
| O13 | any but Dead/Retired | BrokenInvariant | Dead | `Quarantine` | whoever detected it |

Refused pairs: `Parked -Load`, `Cancelled -Load`, `Retired -*`, `Dead -*`,
`Live -Release`, and `Handoff -Release` (a release before enrolment is
`EnrolChanged`, never a direct wake: there is no subscriber yet).

**The three races L1 moved here, as transitions:**

- **Wake-before-park** is O3. The release source's revision is observed in
  `Handoff` *before* the seat drops guards; enrolment then re-probes the
  revision once. A changed revision means `Rerun::Now`: the op is
  immediately resumable, and the waker found no subscriber, which is
  correct because nothing was parked. The mutant "park without the
  re-probe" loses that wake (model W1 in §3).
- **Wake versus fatal cancellation** is O12 then O6. (`WakeLatch` is
  named here as the linearisation point. If the object-wait handback claim
  already linearises wake against cancel, L4a's first task is to show that
  by reading it and driving model W2 against it, and to drop `WakeLatch`.
  That claim is `claim_for_host` with `Handback::Cancelled`
  (`carrick-sched-core/src/lib.rs:8112`; `carrier_loop.rs:662–684`), and
  `notify_ready` matches the incarnation (`carrier_loop.rs:528–534`). A
  second wake cell beside that queue would be a second path; see Q2.) Both race on one
  `WakeLatch` (an `AtomicU8` with states `Armed | Woken | Cancelled(reason)`,
  first CAS wins). A cancel that loses to a wake is not lost: O6 re-samples
  the process's fatal obligation after the dependency is dropped, exactly
  as `OwnerWait::settle` does today, so a fatal that arrives after the
  wake still wins before the op runs. The mutant "drop the second sample"
  lets the op run after a fatal (model W2).
- **A kick between arm and probe** is a *seat* race, not an op race, and
  belongs to L1's `Idle{Armed}`/`Armed` phases: the kick sets an owed bit
  on the seat; the single probe after arming reads it. In the op machine
  it appears only as: a kick never changes `OpPhase` (an op parked in
  `Parked` stays parked when its seat is kicked). The model checks both
  halves (model W3).

**Who holds what across a park.** Nothing. The precondition of O2 is that
the seat has dropped every guard: the dispatcher lock, the MM guard, the
physical custody lock and TTBR0/CR3 swaps are restored before
`park_and_rerun` runs (`refusal.rs` already documents "No object guard may
cross a park"). L4 makes this a type: `Handoff` is constructible only from
a `GuardsReleased` proof that the seat's venue returns when its guard
scope ends (the venue's `Drop`), so a lock held across a park is a compile
error. This is the structural fix for the #3884 lock (§1.4, rows K1 and K2).

### 2.5 What L4 adds to L1's seat machine

No new seat phase. L4 adds three things to the existing transitions:
- **`Stopped -Settle(HandOff)`** needs a `GuardsReleased`
  proof and an op already in `Handoff`, so the seat cannot release with
  the op unpublished (O1 before L1's `Published`).
- **`Armed -RefuseEntry-> Loaded`** keeps an owed kick (model W3b). The
  Busy pre-entry refusal from L2c, or #3965's `DeferEntry`, enters here.
- **`IdleSettling -SettleIdle(_)`** takes the envelope's
  `ZoneObligation`. `Settle(SlotProof)` is the only input that yields
  `SettledSlot`, which closes the `None`-slot proof that L3b removes.

## 3. Loom model plan

**Where.** `crates/carrick-sched-core/src/seat/tests.rs`, in the same
`#[cfg(all(test, feature = "loom"))]` block as L1's two models
(`seat_model_two_tasks_one_seat_releases_capacity_and_progresses`,
`seat_model_terminal_receipt_has_one_consumer`), selected by `just
test-loom` shard b. The models drive the **production** `seat::step`,
`seat::op::op_step` and `WakeLatch` (the atomic is `loom::sync::atomic`
under `cfg(loom)`, `core::sync::atomic` otherwise, the pattern
`loom_models.rs` already uses). A model that re-implements the
transition in the test is not admissible: each mutant below edits
production code and must turn its model red.

**Bound.** Each model has at most three threads and a preemption bound of
3 (`model_with_bound`, `loom_models.rs:26`), so shard b's runtime stays
inside its job. The L4 PR records the shard's last 10 durations against
`timeout-minutes` before adding models (AGENTS.md task rule 12).

| ID | Layer | Model | Threads | Property (asserted in every interleaving) | Mutant that must turn it red |
|---|---|---|---|---|---|
| W1 | L4 | `op_model_wake_before_park_reruns` | operation owner (Handoff→enrol), holder (release) | The op is resumed exactly once; no interleaving leaves it `Parked` after the holder released (no lost wake); the seat reaches `Idle` (capacity freed) in every interleaving where the op parked | Enrol without the single atomic re-probe (O3 removed): the release that lands between observe and enrol is lost; the model deadlocks (`loom` reports it) |
| W2 | L4 | `op_model_wake_versus_fatal_cancel` | holder (release), killer (cancel `NativeFatal`), op owner (settle) | Exactly one of {resumed, cancelled}; if the fatal was published before the op's second sample, the outcome is `Cancelled`; custody retired exactly once; the wake subscription is discharged on both outcomes | (a) drop the second fatal sample after the dependency drop (O6); (b) replace the `WakeLatch` CAS by a load+store (two winners); (c) skip `discharge` on the cancel arm (dropped-ticket counter non-zero) |
| W3 | L4 | `seat_model_kick_between_arm_and_probe` | seat (arm, probe, enter), kicker (kick) | A kick that lands after `Idle{Unarmed}` is observed by the single post-arm probe or by the armed entry; a kick is never consumed by a refused entry (`Armed -RefuseEntry-> Loaded` keeps it owed); a parked op's phase is unchanged by the kick | (a) probe before arm (swap the two steps in the idle path); (b) clear the owed bit on `RefuseEntry` |
| W4 | L4 | `op_model_stale_generation_load_refused` | op owner (resume), exec owner (bump generation) | A `Load` after a generation change that is not an `ExecSuccessor` lands in `Cancelled(Superseded)`; the receipt is never completed into the new image | Remove the generation compare in `op_step(Resumable, Load)` |
| W5 | L4 | `receipt_model_one_consumer_under_retain` | resumer, canceller | A `CrossingReceipt` retained in `RetainedForwardSlot` is taken by exactly one of resume or cancel; the other observes `None` and does not complete | Make `take` clone-and-leave (requires a `Clone` impl, so this mutant is also the `compile_fail` doctest in §2.3) |
| W6 | L5a | `op_model_exec_predecessor_replay` | exec owner (publish successor, retarget seat), predecessor op owner (resume parked forward) | A predecessor's parked receipt is never completed against the successor image: either it completes before the successor is published, or it is cancelled `Superseded`; the predecessor stays `Live` until **both** publish and retarget succeed (v2 §B.1) | (a) retarget before publication; (b) accept any generation on `Load` (the W4 mutant, re-run in this shape) |
| W7 | L5a | `op_model_reserved_signal_on_resume` | signal sender (reserve), op owner (resume), a second member (unblocked by the same release) | A signal reserved at resume is delivered to exactly one task exactly once: either as a handler frame on this task's return (restart decided by `SA_RESTART`) or requeued, never both and never neither; the call result is EINTR only when no restart applies | Restore `route_resume_effects`'s unconditional `Refuse(EINTR)` *and* drop the reservation without requeue (two mutants: the first changes the restart verdict and fails the SA_RESTART arm, the second loses the signal) |

**`carrick-model` (exhaustive, not Loom).** Two table tests in
`seat/tests.rs`, like L1's `seat_accepts_exactly_the_designed_transitions`:
`op_accepts_exactly_the_designed_transitions` (every `(OpPhase, OpInput)`
pair; a deleted or added arm changes the table) and
`op_refusals_leave_phase_unchanged`. These are the deletion witnesses for
O1–O13 individually; the Loom models witness the races.

**Not modelled here, and why.**
- The idle root exit is #3958's (director ruling on #3959).
- Progress under fair scheduling is asserted in W1/W2 only with an
  eventual holder release; Loom cannot express fairness beyond that, so
  the soft-A64 production witness L3a(a) remains the liveness evidence.

## 4. Slice plans

### 4.0 Fences and order

L4 is the join: it starts only after L3a (ARM sub-stack) and L3c (x86
sub-stack) have landed, so it may touch files in both fences. To keep it
reviewable it lands as four PRs, stacked with `gh stack` and landed
collapsed, each on one issue under #3980. Each slice names the files it
may touch; a diff outside the fence is a review P0.

| Slice | Fence (may touch only) | Waits on |
|---|---|---|
| L4a op machine and park | `carrick-sched-core/src/seat.rs`, `seat/**` (new `seat/op.rs`); `carrick-runtime/src/vcpu_loop/executor/carrier/forward.rs` (`block_forward`, `RetainedForwardSlot`); `carrick-runtime/src/vcpu_loop/owner_wait.rs`; `carrick-kernel/src/dispatch/carrier_loop.rs` first-touch functions (the L3a ticket, as consumer); `carrick-runtime/src/prepare.rs` (`Cpl0PoolTestControl` only) and the `carrier-pool-test-control` stop in `soft_a64.rs`; one new `carrick-vmm-kvm/tests/` file | L3a, L3c |
| L4b CPL0 leaf and receipts | `carrick-hal/src/carrier/stop.rs` (new), `carrick-hal/src/isa.rs` (new); `executor/cpl0.rs`, `executor/cpl0/**`; `carrick-x86-cpl0-host/src/{carrier_cpu.rs,cpl0_boot.rs}`; `carrick-runtime/tests/{kvm,soft}_topology.rs` (the #3884 rows) | L4a |
| L4c soft A64 leaf and the one dispatcher | `executor/carrier/soft_a64.rs`; `executor/carrier.rs`; `executor/service/**` (new); `carrick-aarch64/src/persistent.rs` (ticket into `pending`); `scripts/migrate/executor-census-policy.json` (rows for `service/**`) | L4b |
| L4d `MaintenanceRoot` subject | `carrick-sched-core/src/seat.rs`; `carrick-core/src/{entry.rs,terminal.rs}`; `carrick-el1-linux/src/lifecycle.rs`; `carrick-personality-linux/src/lifecycle.rs`; `carrick-core/tests/entry_completion.rs` | L4c and #3965 landed |
| L5a.0 read-only pass and red rows | `carrick-cli/tests/{x86_kvm_run.rs,a64_soft_run.rs}`, fixtures; no production file | L4d |
| L5a.1 deliver the reservation | `forward.rs` (`route_resume_effects`, `resume_retained_forward`); `carrick-hal/src/isa.rs` (`Completion::DeliverSignal`); `executor/cpl0.rs`, `carrick-x86-cpl0-host/src/cpl0_boot.rs` (`complete_forward`); `soft_a64.rs` (resume and the three zone-resume drops); `carrick-el1-linux/src/signal_delivery.rs` (accept the reservation as the retained deliverable); `seat/tests.rs` (W6, W7) | L5a.0 |

Nothing in L4 or L5a touches HVF production code (`carrick-vmm-hvf`,
`vcpu_loop/mod.rs`, `vcpu_loop/binding.rs`): that is L7b. Every slice still
runs `just cross-check-macos` on its exact head, because `carrick-hal`
types HVF compiles against change.

### 4.1 L4a: the parked-operation machine and the park precondition

- **Moves.** `seat/op.rs`: `OpPhase`, `OpInput`, `op_step`, `WakeLatch`
  (§2.4). `block_forward` (`forward.rs:620`) and the L3a owner-memory
  ticket both enter `Handoff` through `ReleaseTicket::park_and_rerun`;
  `OwnerWait::settle` (`owner_wait.rs`) becomes the O6/O7 transitions
  (moved, not copied: the function keeps its name and calls `op_step`).
- **Red first (production entry).** Two rows, each with two guest
  threads: A blocks on a resource B holds, and B releases inside the
  window between A's observe and A's enrolment.
  - KVM x86: a `carrick-vmm-kvm/tests/` row through the production pool
    entry `assemble_cpl0_root_pool` (`carrick-runtime/src/prepare.rs:904`).
  - Soft A64: a pool row through `run_soft_a64_root` (`soft_a64.rs:2953`).

  The window is opened by a pause gate on `Cpl0PoolTestControl`
  (`prepare.rs:795`; today it has `loaded_pre_entry_hook`,
  `injected_death` and `off_root_kick_probe`) and by its soft A64 twin
  under the same `carrier-pool-test-control` feature (`soft_a64.rs:2963`).
  The gate holds A at the `Handoff` boundary until B's release is
  published, which makes it a gate, not a sleep. It only pauses the
  production path. It substitutes no edge and fabricates no step
  (worker rule 14a), so the release, enrolment and wake that run are the
  production ones. A product build has no gate. Expected: A completes
  once. Red status: unknown; the first commit records it. If the row is
  green on main, it stays as a control and L4a's claim becomes structural
  (models W1, W2, W4 and W5, plus the table test). Hook-free
  `carrick run` CLI rows stay as controls.
- **Mutants.** Delete the single re-probe (W1 and the row); drop the
  second fatal sample (W2); load+store instead of CAS in `WakeLatch`
  (W2b); remove the generation compare (W4); each table arm (table test).
- **Hosts.** Hosted Loom shard b; hosted soft A64 (dispatch); KVM x86 and
  soft x86 in this VM class.

### 4.2 L4b: the CPL0 leaf, the receipt and the #3884 lock

- **Moves.**
  - `IsaLeaf for Cpl0Leaf`: one `decode` replaces the exit decode in
    `carrier_cpu.rs` and both doorbell matches in `cpl0_boot.rs`
    (inventory §1.1 rows C1–C3). The `idle_peer_host_files` metric and the
    owner-grant, fork-stock and work-boundary inputs become `NeutralOp`
    arms.
  - `capture_forward` (`cpl0_boot.rs:7050`) is split. Under the custody
    lock it copies the frame, authenticates the MM binding and **mints a
    `CrossingReceipt`** (today `ProductionForwardFrame`, `:6178`), bumps
    the forward counters, and **drops the lock**. The service then runs
    against an `MmVenue` that holds the stopped CPU's lease, not the
    `Arc<Mutex<Cpl0HostCustody>>` shared by every CPU (`:6145`).
    `complete_forward` (`:7105`) takes the receipt by value and adds the
    generation check (§2.3 step 4).
  - The idle-peer `RootSettled` fatal arm (`cpl0_boot.rs:6834–6836`) is
    unreachable from valid input (design v2 §A: `exec_owner.rs:899–902`
    returns `NotHere` for a root settlement on `ExecSettleLane::Peer`).
    The merged decoder keeps it as a typed invariant (a `Quarantine`, not
    a host string error), with a negative control: v2 witness L4(a),
    planned in §4.3.
  - The resumed twin gets the same split: `with_retained_forward`
    (`cpl0_boot.rs:7164–7193`) holds custody from `:7173` across
    `service(&mut venue)` at `:7192`, which is the resumed dispatch and
    readiness hook (`forward.rs:824–837`).
  - The carrier dispatcher mutex (`executor/cpl0.rs:466` to `:716`;
    `forward.rs:813` to `:855`/`:860`) is still held across the writer
    after the split. It is per carrier, not per CPU, so it also
    serialises other CPUs' crossings behind one blocking host write. L4b
    narrows it to the dispatch call and releases it before host I/O sinks
    (`dispatch/fs.rs:2062`, `:2073`) only if witness (ii) stays red with
    custody released; otherwise that is a follow-up issue, not L4b scope.
- **Red first.**
  - (i) **#3884 regression row, ported:** `crates/carrick-runtime/tests/kvm_topology.rs::kvm_service_panic_ends_run`
    and `soft_topology.rs::soft_service_panic_ends_run` from draft PR #3884
    (head `d6d11320dc`): a guest `write(2)` whose stdout writer panics must
    end the run with SIGABRT (134), refuse new admission, and leave the
    custody lock unpoisoned for a fresh run. Red on main today for the
    stated reason (`physical custody poisoned`, recorded on #3884). If
    #3884 lands first, L4b turns its rows from red to green rather than
    porting them.
  - (ii) **cross-CPU progress under a blocking host write:** two guest
    threads on two physical CPUs; A writes to a host pipe nobody drains
    yet, B makes any forwarded call. With the lock held across A's writer,
    B cannot capture. Expected: B completes while A is still blocked. Red
    status: source-proven (the lock at `:7058` spans the callback at
    `:7080`); recorded in the first commit.
  - (iii) **receipt negatives**, through the real `complete_forward`:
    stale generation, wrong slot, wrong MM, consumed twice (compile
    error). Each asserts the refusal *and* that the frame bytes on the
    private stack and the seat phase are unchanged.
  - (iv) **L4(c) from design v2:** `hlt` on a legitimate idle boundary
    and on a loaded off-root stop: owed kick preserved, no save as the
    leader.
- **Mutants.** Hold the lock across the service again (ii and i red);
  remove each of the four receipt checks one at a time (iii red); delete
  each merged decoder arm (structural table over the decode, plus the
  production rows that reach it); make the receipt `Clone`
  (`compile_fail,E0599` doctest flips).
- **Hosts.** Hosted KVM x86 and soft x86; `just build-cpl0`;
  `cross-check-macos`.

### 4.3 L4c: the soft A64 leaf and one service dispatcher

- **Moves.** `IsaLeaf for SoftA64Leaf`: `SoftZoneExit` plus the service
  ticket become a `StopEnvelope` with `pending: Some(RetainedNativeService)`.
  `executor/service/` gets one role owner per file (v2 §B.3); its
  dispatcher replaces both `service_loaded_stop` and both
  `service_idle_stop` (inventory §1.1). `IsaExitService` is deleted with
  its two impls.
- **Red first.** Structural: the dispatcher's routing table (each
  `ExecutionStop` × `EntryVenue` pair to one role owner), plus the
  unchanged production rows on all three hosted lanes, including the
  #3901 zone-custody rows as controls:
  `a64_soft_run.rs::soft_run_two_threads_pipe_wait_resumes_ipc_custody`
  (`:460`), `::soft_run_two_threads_epoll_pwait_resumes_ipc_custody`
  (`:481`) and `::soft_run_two_threads_pipe_read_into_untouched_mmap_page`
  (`:504`). Design v2's
  L4(a) (peer-handback `NotHere` is not fatal) and L4(b) (root custody
  consumes the settlement exactly once and fences entry between seal and
  retarget) are expected-green controls on the production entry.
- **Mutants.** Delete each dispatcher arm; restore one ISA-local
  `service_loaded_stop` (the structural test asserts the trait has no
  impls left: a `compile_fail` on `impl IsaExitService`).
- **Hosts.** Hosted soft A64 (dispatch), KVM x86, soft x86;
  `cross-check-macos`.

### 4.4 L4d: `MaintenanceRoot` replaces `RingLeaderHome`

- **Moves.** The loaded lease that keeps running ring work after its
  leader's raw exit is stopped with `StoppedSubject::MaintenanceRoot`.
  The ring's exit path asks the envelope's subject instead of
  `RingLeaderHome::retire(record.loaded_home)`
  (`carrick-personality-linux/src/lifecycle.rs:1931–1933` at #3965 head
  `66ae00f9e6`). Deleted: `seat::RingLeaderHome` (`seat.rs:217–239` at
  that head), the `leader` parameter of `retire_current_with`
  (`carrick-core/src/entry.rs:476–491`) and of the terminal builder
  (`carrick-core/src/terminal.rs:1423`, `:1441`), and the home-record
  fallback in `carrick-el1-linux/src/lifecycle.rs` `exit_record_id`
  (`:1379`) and `runs_on_slot` (`:1392`).
- **Witness.** #3965's root-raw-exit-beside-a-sibling row (L1's fixture
  `x86_root_raw_exit_sibling.S`) stays green on KVM and soft x86; the
  `entry_completion.rs:3679–3693` tests are retired with the code they
  cover and replaced by a stronger subject-routing test. Deletion
  mutant: route a `MaintenanceRoot` stop as `LeaseLeader` (the leader's
  record would be saved as the run root's state: red on the row).
- **Hosts.** Hosted KVM x86, soft x86, soft A64 control; `build-cpl0`.

### 4.5 L5a.0 and L5a.1

- **L5a.0 (read-only, then red rows).**
  - Name, with a `carrick trace` run and real values, which authority
    owns a forwarded task's pending set on CPL0 and on soft A64 at the
    moment of resume (Q4).
  - Add rows R0–R5 (§5.2) on the production entries:
    `carrick-cli/tests/x86_kvm_run.rs` (KVM, and soft x86 with
    `CARRICK_VCPU=soft`) and a new `carrick-cli/tests/a64_soft_run.rs`
    row through `carrick debug soft-run`. There is no ARM CLI row for
    SA_RESTART on a forwarded read today. Each row compares with the
    Docker oracle (amd64 here; the arm64 oracle row is a `follow-up`
    issue, never in this PR). Record red/green per row and lane.
  - The existing green `mounted_static_x86_sa_restart_host_signal_resumes_enrolled_read`
    (`x86_kvm_run.rs:9498`) does not hit a reserved signal at resume and
    does not count.
- **L5a.1 (the fix).** §5.3. Witnesses: R0 turns green on KVM x86 and
  soft A64 on both the `SA_RESTART` and the no-`SA_RESTART` arm; every
  other row that was red turns green; every green row stays green.
- **Mutants.** Restore the unconditional `Refuse(EINTR)`; drop the
  reservation without requeue; skip the `action_generation`
  revalidation (R5 red); deliver before writing the restart marker.
  Models W6 and W7.
- **Hosts.** Hosted KVM x86, soft x86 and soft A64 (dispatch);
  `cross-check-macos`; `build-cpl0` (the ring delivery owner changes).

### 4.6 ISA witnesses (planned)

Per the landing check, each code PR names one test per ISA. Planned:

- L4b: `arm=n/a (CPL0 leaf only; the ARM decode is L4c's)`;
  `x86=crates/carrick-runtime/tests/kvm_topology.rs::kvm_service_panic_ends_run`.
- L4a: the two Handoff-gate rows named when L4a's first commit adds them
  (one in `carrick-vmm-kvm/tests/`, one soft A64 pool test).
- L4c: `arm=crates/carrick-cli/tests/a64_soft_run.rs::soft_run_two_threads_pipe_wait_resumes_ipc_custody`;
  `x86=crates/carrick-cli/tests/x86_kvm_run.rs::mounted_static_x86_root_raw_exit_leaves_sibling_running`.
- L4d: `x86=crates/carrick-cli/tests/x86_kvm_run.rs::mounted_static_x86_root_raw_exit_leaves_sibling_running`.
  ARM is **not** n/a by assumption: the ARM-scheduler arm of
  `exit_record` (`carrick-el1-linux/src/lifecycle.rs:923–925` at #3965's
  head) also calls `exit_record_id`, so it can reach the home-record
  fallback. L4d's first commit reads whether a soft A64 raw exit with no
  switched-in record reaches it. If it does, the ARM witness is a soft A64
  root-raw-exit-beside-a-sibling row added there. If it does not, the line
  is `arm=n/a` citing that read.
- L5a.1: the R0 row per ISA (§5.2), named when L5a.0 adds them.

This design PR itself changes no code: `ISA witnesses: arm=n/a (design
document only, no code path changed); x86=n/a (design document only, no
code path changed)`.

## 5. L5a design: a signal reserved on resume is delivered, not EINTR (#1090)

### 5.1 What happens today (read at L1 head `ababd53e54`)

1. A retained forward's continuation resumes: `resume_retained_forward`
   (`carrier/forward.rs:789`) calls `resume_blocked_lease`, then
   `route_resume_effects(result.take_resume_effects())` (`:807`).
2. `route_resume_effects` (`forward.rs:883–892`) returns
   `ResumeEffect::Refuse(LINUX_EINTR)` whenever `reserved_signal` is
   `Some`, **regardless of `restart`**. The `ReservedSignal` is dropped at
   the end of that function.
3. `ReservedSignalInner::drop` (`carrick-kernel/src/kernel/continuation/readiness.rs:113–126`)
   sees `settlement == 0` and calls `SignalAuthority::requeue_reserved`
   (`kernel/objects/signal.rs:1521`), which pushes the exact pending entry
   back to the **front of the queue it came from** (thread or task).
4. The forward completes with `-EINTR` (`complete_forward`, `forward.rs:810`).
   On CPL0, `complete_forward` (`carrick-x86-cpl0-host/src/cpl0_boot.rs:7146–7153`)
   publishes the interrupted native ordinal when the value is EINTR.
5. At the guest's next return to user, the shared signal-delivery owner
   (`carrick-el1-linux/src/signal_delivery.rs:340–353`) dequeues whatever
   is deliverable *then* and, for a handler with `SA_RESTART`, calls
   `restart_forwarded` (x86: `carrick-x86-cpl0/src/linux_personality.rs:513–529`,
   which consumes the published ordinal; ARM: `carrick-el1-linux/src/arm_signal.rs:166–178`,
   which requires the mailbox checkpoint marker `esr == 0xfffe`).

Callers of `resume_retained_forward`: CPL0 `resume_blocked`
(`executor/cpl0.rs:1065`, call at `:1080`) and soft A64 `resume_blocked`
(`carrier/soft_a64.rs:2570`, call at `:2639`). Soft A64's zone resume takes
the reservation at `soft_a64.rs:1594` and has three more drop-to-requeue
sites (`:1635`, `:1656`, and the scope end after `:1689`),
and ARM's `zone_wait_return` maps `Handback::Signal` to EINTR
(`carrier/aarch64.rs:31`). The current unit test
`reserved_signal_refuses_guest_call_and_requeues_the_reservation`
(`carrier/forward/tests.rs:263`) pins today's behaviour; L5a replaces it
with a strictly stronger one and records the retirement in
`.github/retired-tests/`.

Two facts limit step 5. `restart_forwarded` consults only the
native-restartable list, never the continuation's own `RestartDecision`
(`restart_interrupted`, `executor/carrier.rs:689`, is applied only on the
`Continue` arm). And soft A64 always passes `restart_eligible = true`
(`soft_a64.rs:556`, `complete_native_signal_return(value, true)`).

**There are already two delivery implementations; L5a must not add a
third.** HVF's HVPatch loop resumes through `vcpu_loop/mod.rs:1556`
`resume_persistent_continuation`, stores `continuation_restart` and
`reserved_signal` (`:1617–1619`), and `service_signals_threaded`
(`:2773`) delivers the reservation through the runtime's host-side
`deliver_reserved_signal_with_restart` (`vcpu_loop/signal.rs:1490`),
which refuses a native-signal-owner binding (`mod.rs:2788`). CPL0 and soft
A64 bindings are native-signal-owner bindings, so their owner is the
ring's `deliver_signal_on_syscall_return`
(`carrick-el1-linux/src/signal_delivery.rs:273`). L5a routes the carrier
lanes to the ring owner. The HVF host-side twin is listed for deletion at
L7b, not touched here.

So the shared kernel **already has** the restart half (step 5). The defect
is the round trip in steps 2–4: the reservation, which already carries the
exact action, its `action_generation`, `mask_generation`, the effective
and temporary wait mask, and the siginfo (`readiness.rs:98–111`), is
thrown away and the signal is re-dequeued later under whatever mask and
action hold at that moment.

### 5.2 Where that round trip is guest-visible

R0 is design v2's L5a witness, and its red is source-proven. R1–R5 are
hypotheses about where the round trip is also visible in the guest's
result. Each is recorded red or green on the production entry by L5a.0
before any fix commit. They are ordered by how likely they are to be red.

**R0 (v2 witness, the receipt).** A retained host-forward `read`, with a
signal reserved at resume, runs on KVM x86 and soft A64, once with
`SA_RESTART` and once without. The row asserts the guest-visible result
(handler ran once; the `read` restarted, or returned `-1 EINTR`). It also
asserts a **receipt that the reserved continuation signal itself was
delivered**: the run report counts a reservation consumed by the deliver
arm (`ReservedSignal::consume` returned `true`, `readiness.rs:262`) and
zero requeued from resume (`requeue_reserved`, `signal.rs:1521`). The
counter names are L5a.0's to choose and pin in the contract. Red on main,
source-proven: `route_resume_effects` drops every reservation
(`forward.rs:887–888`), so the consumed count is zero and the requeued
count is one, whatever the guest result shows. The existing green
enrolled-read `SA_RESTART` row does not reserve a signal at resume, so it
does not count (v2).

| # | Scenario | Linux result (man pages: `signal(7)` "Interruption of system calls and library functions by signal handlers", `ppoll(2)`, `pselect(2)`) | Risk with the round trip |
|---|---|---|---|
| R1 | `ppoll`/`pselect6`/`epoll_pwait` with a temporary mask that unblocks `SIGUSR1`, persistent mask blocks it; a second thread sends `SIGUSR1` while the call waits on a **host-backed** fd | handler runs, then the call returns `-1 EINTR`; the persistent mask is restored after the handler | the forward completes and the temporary mask is retired before step 5; the requeued signal is blocked again, so the call returns EINTR and the **handler does not run** |
| R2 | process-directed signal, two threads: A blocked in a forwarded host `read` with an `SA_RESTART` handler; B running with the signal unblocked | exactly one thread takes the signal; if A took it, A's `read` restarts transparently | the requeue goes to the task queue; B may dequeue it at its next boundary, while A already returned `-1 EINTR` without running a handler: a spurious EINTR under `SA_RESTART` |
| R3 | single thread, `SA_RESTART`, host `read` on a pipe from the host | the read restarts after the handler | likely already correct through step 5 on CPL0; on soft A64 it depends on whether its forward completion writes the `0xfffe` marker. Record, do not assume |
| R4 | single thread, no `SA_RESTART` | handler runs, `read` returns `-1 EINTR` | likely correct today; a control row |
| R5 | `sigaction` changed between reservation and resume (`action_generation` moved) | the new action applies | the round trip happens to do this right; the direct path must revalidate `action_generation` or fall back to requeue. Control row with a mutant |

### 5.3 The change

One neutral change in `forward.rs`, one new `Completion` arm consumed by
both leaves, no new delivery code:

1. `route_resume_effects` stops returning `Refuse(EINTR)`. It returns
   `ResumeEffect::Deliver { restart, reservation }`, carrying the
   `ReservedSignal` (no drop, so no requeue).
2. `resume_retained_forward` completes the forward with
   `Completion::DeliverSignal(SignalReservation)` (design v2 §B.2), where
   `SignalReservation` is the existing `ReservedSignal` plus the
   `RestartDecision` already computed by the continuation. It is not a
   new signal type.
3. The leaf's `IsaLeaf::complete` writes the EINTR return, the restart
   marker (x86: today's `publish_forwarded_interrupted_ordinal`; ARM: the
   `0xfffe` checkpoint marker and `far = arg0` that `rewind_forwarded_frame`
   expects), and hands the reservation to the ring's signal-delivery
   owner as the **first** deliverable at this return. The ring already has
   a retained-deliverable slot: `process.take_pending_signal_delivery()`
   returning a `PendingSignalDelivery` (`signal_delivery.rs:318–333`) is
   consumed before `take_deliverable_after_suspend` (`:350`). The
   reservation enters as that value, not through a new hook. The host
   side settles the `ReservedSignal` with `consume` (`readiness.rs:262`)
   only after the ring acknowledged the install, so `Drop` requeues it on
   every failure path.
   **Open (Q4):** the `ReservedSignal` is a host `carrick-kernel`
   `SignalAuthority` object, while `PendingSignalDelivery` is ring state.
   The carrier for that crossing is most likely the existing host-signal
   ingress (`signal_ingress_producer::publish_loaded_ingress`, which
   `transfer_native_fatal` already uses), extended with one typed
   "reserved delivery" record. L5a's first commit is a read-only pass that
   names which authority owns a forwarded task's pending set on CPL0 and
   on soft A64, with real values from a trace, before any fix commit.
4. **Revalidation before delivery** (R5): if `action_generation` or
   `mask_generation` moved, the reservation is dropped (requeued, exactly
   today's behaviour) and the call completes EINTR with the restart marker.
   This keeps the existing path as the stale fallback, never as a second
   delivery implementation.
5. A fatal default action (`SIGKILL`, or default-terminate with no handler)
   is never returned through the forward: it goes to the existing
   `transfer_native_fatal` (`vcpu_loop/owner_wait.rs:67`) path, and the
   op machine's O5/O6 (§2.4) decide it.

**Exec-predecessor replay** (moved to L5a by the director's L1 ruling):
the reservation and the retained receipt both belong to the predecessor
image. If an exec publishes a successor between reservation and resume,
the receipt's generation check (§2.3 step 4) refuses the completion and
the op goes `Cancelled(Superseded)`; the reservation is dropped and
requeued, so the signal is seen by the successor under the successor's
actions (handlers reset to default by exec). Model W6 and witness L5a(d).

### 5.4 Backends reached

| Backend | Reached by L5a | Why |
|---|---|---|
| KVM x86 (CPL0) | yes | `resume_retained_forward` is its resume path |
| soft x86 (CPL0 on the soft CPU) | yes | same seat and leaf as KVM |
| soft A64 | yes | shares `resume_retained_forward` (inventory §1.3) |
| HVF | no, until L7b | HVF still resumes through `binding.rs` `resume_persistent_continuation`; its twin of the routing is listed in §1.3 and deleted at L7b |
| bhyve, NVMM, KVM ARM `run_elf_kvm` | no | legacy `run_elf` lanes without the shared forward path (L9a/L9b) |

## 6. Open questions for the director

Reversible forks are decided in §0 and are not repeated here. These are
the hard-to-undo ones: ownership, ABI, or guest-visible semantics.

- **Q1 (ownership): who owns the parked-operation machine?** This design
  makes `carrick-sched-core::seat::op` the owner. It moves
  `OwnerWait::settle` (`R/owner_wait.rs:36–53`, the #3918 mechanism) into
  it. Does the #3918 owner agree to that move, or should `OwnerWait` stay
  the owner, with the op machine calling it?
- **Q2 (one wake path):** should L4a prove that the object-wait handback
  claim (`claim_for_host`, `sched-core/src/lib.rs:8112`) already
  linearises wake against cancel, and drop the proposed `WakeLatch`? This
  design says yes: a separate latch would be a second wake path. Please
  confirm, since it decides whether model W2 targets the object-wait queue
  or a new cell.
- **Q3 (guest-visible): where does a reserved signal go after resume?**
  Today it is requeued and any eligible thread may take it later (R2).
  This design delivers it on the reserving thread's own return, and
  requeues only when its action or mask generation moved. This is
  consistent with `signal(7)`, under which a process-directed signal goes
  to one thread that does not block it. Once the reservation has picked
  this thread, delivering it here keeps that choice. It is still a visible change in which thread
  runs the handler.
- **Q4 (ABI): a typed "reserved delivery" record on host-signal ingress.**
  The host `ReservedSignal` has to reach the ring's
  `PendingSignalDelivery` (§5.3). The likely carrier is
  one new record kind on the existing ingress page. That is a layout
  change on both image ABIs. If you approve it, L5a.1 pins literal sizes
  and offsets for both images (AGENTS.md task rule 14c). The alternative
  is to have the carrier replay the reservation into the ring's queue
  front and set a "deliver first" flag. That changes no layout but is a
  weaker binding.
- **Q5 (overlap): L2c versus #3965.** #3965's head already returns
  admission Busy without poisoning custody
  (`carrick-x86-cpl0-host/src/carrier_cpu.rs:933–938`) and parks the
  entry through `EntryReleaseSource`/`DeferEntry`. That is L2c's scope.
  L4a will consume whichever lands. Is L2c now #3965, or are both meant
  to land?
- **Q6 (scope): the carrier dispatcher mutex (K3).** It is held across
  host I/O on capture and on resume. Should L4b own narrowing it, or is
  it a separate `follow-up`? This design narrows it in L4b only if
  witness (ii) shows it, and not only custody, blocks the second CPU.
- **Q7 (dependency): L4d needs #3965 to have landed.** If #3965 is still
  open when L4c lands, L4d waits, and `RingLeaderHome`'s deletion moves
  with it. #3980's acceptance ("every listed interim is deleted") then
  waits too.
- **Q8 (CI headroom).** Seven Loom models (W1–W7) go into shard b. The
  L4a PR records the shard's last 10 durations against `timeout-minutes`
  before adding them. If headroom is under 25%, should the new models go
  to a third shard (`test-loom-c`), or should the bound drop from 3 to 2?
  Dropping it is a weaker model.
- **Q9 (ownership): one native-service ticket holder.** D7 keeps two
  ticket holders behind `I::PendingService`: soft A64's
  `RetainedNativeService` (`carrick-aarch64`) and CPL0's `Pending*` structs
  (`carrick-x86-cpl0-host`). Both are built on the shared `ServiceTicket`.
  Merging them means moving `RetainedNativeService` into a neutral crate
  that both carriers already depend on (`carrick-hal` or
  `carrick-core-abi`), and giving the CPL0 per-operation data (the exec
  receipt, the manifest, the grant window) a typed payload slot. Should
  that be an L4 slice, or a tracked `seam` after L4c?

## 7. Where each claim comes from

- Read for this document: every `path:line` in §1, at `ababd53e54` or the
  #3965 head `66ae00f9e6`. #3884's rows were read at its head
  `d6d11320dc`. A second pass re-read the rows that §§2–5 build on
  against the same heads. It corrected the soft A64 drop sites (S4), the
  `transfer_native_fatal` line, the #3901 control rows and L1's base. It
  also found that `carrick-hal` cannot name `RetainedNativeService`, which
  gave D7 and Q9.
- Not run, apart from `just xtask executor-census` on `main` `c597b51e8`
  to read the ratchet baseline in §1.5. Every "red" is marked
  source-proven or "record at lane start". A slice whose row turns out
  green on main keeps the row as a control and narrows its claim to the
  structural one, with deletion mutants only (the v2 rule).
- Not read in full: HVF's legacy `run_threaded_loop` internals, and the
  soft A64 `facade.rs` `run`/`run_seated` bodies. Neither is in L4 or
  L5a's fence.
