# S3b plan: one executor, soft A64 first (#3592, #3352)

Status: implementation plan for slice **S3b** of
[`carrier-lifecycle-trait.md`](carrier-lifecycle-trait.md), section 3. No
production code changes with this note. It is written so the coding lane can
start as soon as S3a (#3628, stacked on S1 #3598) lands.

All `file:line` references are at `origin/main` `3260516d00` under `crates/`,
unless a branch is named. S1 is cited at `lane/3592-carrier-topology`
`4f204d6630`, and S3a at `work/s3a-carrier-cpu-3592` `8986661d91`.

## What S3b delivers, in one paragraph

Today soft A64 runs only its root, on the calling thread, outside the
executor pool. A thread `clone` is refused in ring with a counted `EAGAIN`.
After S3b, soft A64 runs inside the same executor pool as KVM x86 and soft
x86. One `CarrierExecutor<C, B>` is the x86 executor generalized, and every
guest entry goes through a linear `ArmedKick`. Soft A64 publishes
`RingScheduled`, and its seat executor adopts host-owned thread births. A
musl `pthread_create`/`join`, a raw `clone` with a `CLONE_CHILD_CLEARTID`
futex join, and Go hello then run on soft A64 and match the arm64 oracle.

**The finding that changes the note's S3b row:** generalizing the x86
executor is not enough to make soft A64 threads run. x86 births are
native-owned and run inside the leader's lease. ARM births are host-owned
(`Unmanaged`), and only an HVF-bound step turns them into a runnable thread
(section 1.4). Stamping `RingScheduled` without that step turns today's
prompt `EAGAIN` into a hang. Lane C3 measured that hang on #3352 (run
47253511299): slot 0 `IdleWfi`, `switches=0`, and no zone record for the born
thread. S3b therefore also generalizes the birth-materialization step.

## 1. Existing-mechanism inventory

Kinds: **N** already neutral, **X** x86-specific, **H** HVF-specific,
**S** soft-A64-specific, **T** test-only.

### 1.1 `Cpl0PersistentExecutor` (`carrick-runtime/src/vcpu_loop/executor/cpl0.rs`)

The x86 executor is already generic over its CPU and memory custody:
`Cpl0PersistentExecutor<M: CarrierCpuIo, Mem: CarrierMemoryIo = M>` (`cpl0.rs:424`),
with the factory at `cpl0.rs:86`. `CarrierCpuIo` is a sealed x86 trait
(`carrick-x86-cpl0-host/src/carrier_cpu.rs:123`). The module compiles only on
Linux x86_64 (`executor.rs:41`). The only concrete KVM name is the alias
`KvmExecutorFactory` (`prepare.rs:705`). The note says this executor runs over
`CarrierCpuBackend`. It actually reaches the CPU through
`ProductionCpuLease` (`carrick-x86-cpl0-host/src/cpl0_boot.rs:7184` `claim`).

| Item | Where | Kind | S3b |
|---|---|---|---|
| `create`: one executor per bound CPU; claims the slot, checks `physical_slot`, builds `idle_kick` from `M::for_current_thread_kick()` | `cpl0.rs:374–421` (kick at `:410`) | N | moves into `CarrierExecutor` |
| Executor fields | `cpl0.rs:424–450` | `physical: ProductionCpuLease` and `bound_host_fds` are X; the rest are N | X fields go behind the seat hook (2.2) |
| `Cpl0RootBinding::replace_exec` | `cpl0.rs:111–147` | N pattern, X rebind closure | moves; the closure becomes a binding hook |
| `settle_lane` (the one terminal-error path) | `cpl0.rs:1212` | N | moves |
| `reschedule` rule | `cpl0.rs:1229–1242` | N rule; `can_save_loaded_leader` is X (`cpl0_boot.rs:5295`) | moves; predicate becomes a seat hook |
| Blocked-continuation resume | `cpl0.rs:1309–1421` | N, except `with_retained_forward` and `sample_host_readiness` (X) | moves |
| Exit budgets | `cpl0.rs:1422–1436` | N | moves |
| **Arm** | `cpl0.rs:1437` → `arm_loaded_kick` (`cpl0_boot.rs:5393`) → `arm_run_kick` (`carrier_cpu.rs:494`) | N order, X mechanics | replaced by `ArmedKick::arm` |
| Test pre-entry hook (`kvm-pool-test-control`, `carrick-runtime/Cargo.toml:45`) | `cpl0.rs:1438–1441` | T | becomes the neutral pause point for the kick witness (3.1) |
| **Disarm 1:** final reschedule check | `cpl0.rs:1444`, disarm `:1447` | N | deleted: token `Drop` |
| **Disarm 2:** pending host signal (`has_unblocked_pending_for`) | `cpl0.rs:1456–1462`, disarm `:1463` | N | deleted: token `Drop` |
| **Disarm 3:** test off-root arm failure | `cpl0.rs:1467`, disarm `:1470` | T | deleted: token `Drop` |
| **Disarm 4:** after `run_loaded` | `cpl0.rs:1474`, disarm `:1475` | N | deleted: token `Drop` |
| **Disarm 5:** `disarm_guest_idle` | `cpl0.rs:1928` | N | idle arm gets the same token (2.1) |
| Physical-doorbell exits: root fork seed, `load_native_x86_exec` (`:1518`), `carrick_vmm_kvm::initial_process_exit` (`:1529`), root exec | `cpl0.rs:1493–1573`; `cpl0/root_exec.rs:55/108/136` | X | stays x86: an `IsaExitService` hook |
| Kick and syscall-trap exits | `cpl0.rs:1574–1587` | N | moves |
| `run_idle_lane` | `cpl0.rs:1604–1709` | budget and `SettledIdleSlot::admit` are N; `run_idle_peer` and doorbells are X | splits |
| `arm_guest_idle`, `has_physical_idle_lane`, `wait_in_guest` | `cpl0.rs:1912/1908/1931` | N via hooks | move |
| `load`/`save` (`X86_64V1`, `X86ArchContext`, kernel stack) | `cpl0.rs:1725–1754`, `:1818–1889` | X | the ISA binding's image hooks |
| `retarget_loaded_task`, `hardware_kick`, `audit_boundary`, `destroy` | `cpl0.rs:1786/1769/1897/1904` | N pattern, X hooks | move |
| `Cpl0TaskBinding` and its `PersistentTaskBinding` impl (`validate_x86`) | `cpl0.rs:1937–2229` | X | becomes the x86 `IsaTaskBinding` |
| `Cpl0TaskBindingDirectory` (already an alias of `TaskBindingDirectory<Cpl0TaskBinding>`) and its resolver impl | `cpl0.rs:2231–2284` | N, except `ExecSuccessorCustody::Cpl0` (`:2271`) | becomes the one directory |

The `PersistentExecutor` contract is `executor/backend.rs:695` (22 methods,
`:698–792`). `PersistentTaskBinding` is `executor/binding.rs:41`, and
`TaskBindingResolver<B>` is `binding.rs:610`. Neither changes shape in S3b.

How x86 gets tasks: the host builds one binding, for the root
(`prepare.rs:767`, published dormant at `:774`). Every later thread is
native-owned. It is admitted by `admit_thread_stock`
(`carrick-x86-cpl0/src/native_process.rs:305`, defined at
`carrick-el1-linux/src/native_process_runtime.rs:4742`) and runs inside the
leader's lease (`cpl0.rs:1195–1199`, `:1222–1228`). **x86 has no host-owned
birth path.**

### 1.2 `HvpatchPersistentExecutor` and `HvpatchTaskBinding`

- `HvpatchPersistentExecutor<V: Aarch64PersistentCarrier>`: struct at `executor/backend.rs:268`, its `PersistentExecutor` impl at `:1209`.
- `HvpatchTaskBinding` is defined at `vcpu_loop/continuation/quantum.rs:260`.
  The note places it in `binding.rs`; `executor/binding.rs:124` only implements
  `PersistentTaskBinding` for it.
- `Aarch64PersistentCarrier`: `carrick-aarch64/src/persistent.rs:29`. Its only
  implementor is HVF (`carrick-vmm-hvf/src/hvf_aarch64_engine.rs:2779`). Register load,
  save and run are **not** on this trait. The executor calls `Aarch64EngineCore`
  directly (`backend.rs:1427` run, `:1620`, `:1643` snapshot).

| Piece | Where | S3b or later |
|---|---|---|
| ARM load identity: `TaskLoadIdentity` (`executor/binding.rs:34`), `new_with_stage1_mm` (ASID-generation check), `validate_state` (mm, ASID, ABI, version, TTBR0/TTBR1 against the stage-1 lease), `begin_asid_load`, `stage1_ttbr0`, `publish_address_space`/`withdraw_address_space`, `address_space_is_retiring`, `replacement_with_stage1_mm` (exec retarget) | `quantum.rs:261`, `:299–319`, `:550–575`, `:475`, `:524`, `:513/:531`, `:469`, `:440` | **S3b**: moves into the ARM `IsaTaskBinding` |
| COW invalidation hooks | `quantum.rs:493`, `:537` | **S3b**, with the identity |
| Register image capture: `cpu_save`, `set_zone_save`, `set_terminal_save`, `take_cpu_save` | `quantum.rs:265`, `:386–422` | **S3b**: the ARM image hooks |
| Executor-side identity checks `retarget_loaded_task`, `validate_loaded_hardware_identity` | `backend.rs:1497`, `:1564` | **S3b**: the generic executor calls the binding |
| `Aarch64BindingOps::for_carrier::<V>`, pinned to `HvfPersistentCarrier` under `cfg(macos, aarch64)` | `quantum.rs:240–257`, `:329–340` | S3c |
| `backend: Box<dyn Any>` and its downcasts | `quantum.rs:262`, `:810–855` | S3c |
| Quantum, settlement and terminal fields | `quantum.rs:268–271`, `:581–669` | stays; S3c renames (note 2.4) |
| Per-CPU group of `Aarch64PersistentCarrier` | `persistent.rs:46–112` | S3c (HVF's `CarrierCpu`) |
| Attach and detach of task engines | `persistent.rs:117–130` | S3c |
| Shared-MM retirements (vfork, `CLONE_VM`) | `persistent.rs:154/207/214`; `retire_detached_shared_mm_edge` `quantum.rs:751` (called at `executor.rs:1381`); `shares_another_process_inventory` branch `backend.rs:517` (inside `retire_detached_address_space_with`, `:469–545`) | **S6/S3c**: fork-shaped |
| Fork-child activation: `PreparedVforkChildActivation`, `TaskActivationProof`, `TaskSubmissionShape::ProcessBirth` | `executor/binding.rs:1156–1197`, `:1040`, `:1025`; consumed at `executor/settlement.rs:78`, `executor.rs:1523–1537` | **S6/S3c** |
| Failed-clone retirement | `backend.rs:1159`, `:1171` | S3c |

### 1.3 Soft A64's single-seat runner (`carrick-softcpu-aarch64-host/src/runner.rs`)

| Item | Where | Note |
|---|---|---|
| `run_single_process` → `_with_executor` → `_with_executor_and_setup` | `:957`, `:966`, `:979` | the only production entry. `carrick debug soft-run` calls it (`carrick-cli/src/debug_soft_run.rs:145`) |
| The root runs on the calling thread | `:1229–1281` (`drive_single_process_syscalls` inline at `:1266`) | no other host thread is spawned |
| `drive_single_process_engine` / `drive_single_process_syscalls` | `:1335` / `:1387` | |
| `SOFT_CARRIER_ACTIVE` | `:291`; set only by `SoftCarrierLease::try_acquire` (`:309–315`, `AcqRel` CAS); cleared only by its `Drop` (`:318–321`, `Release`); held by `El1ApertureScope._lease` (`:332`); taken at `:989` and `:1344` | **guards process-global state:** `EL1_REGION_HOST_PTR` (`carrick-el1-abi/src/lib.rs:4116`) and the IPC window (`record_ipc_window_host`, `lib.rs:4293`). See risk R4 |
| One slot | `SOFT_ZONE_SLOT = 0`, `SOFT_ZONE_DRIVER`, `SOFT_ROOT_ASID = 1` (`:359–364`) | |
| `SoftStoppedSlot: StoppedSlotBackend` | `:396–408` | SGI target fixed at 0; `prepare_driver` is a no-op ("one executor drives only slot 0") |
| `SoftZone` (scheduler scope, slot kicker, root participation) | `:368–381` | already shaped like an HVF executor's first load |
| Capability refusal before dispatch | `:1722–1738` | counted |
| **Fail-closed fork and thread outcomes** | `:1878–1883` (the `other =>` arm covers `DispatchOutcome::Fork`, `carrick-kernel/src/dispatch/outcome.rs:592`, and `CloneThread`, `:727`) | the note cites `:1911–1916`; the code has moved |

**The "five hand-written disarms" are the x86 executor's** (1.1), not the
soft runner's. The soft runner arms nothing. Its `RunControl` stop word is
read at every block entry (1.4).

### 1.4 Soft A64 seats and the stage-2 arbiter

| Item | Where | Note |
|---|---|---|
| Capability record | `facade.rs:100–114`: `RootOnly` (`:109`), `CpuCount` 1, `VcpuBudget` 1. On S1: `SoftArmCarrier::per_vm_vcpu_max() = 1` (`facade.rs:95–100` on the S1 branch), so `carrier_topology` answers one CPU | |
| `SoftRunSeat` | `facade.rs:2036`: `control: RunControl`, `mpidr`, `sgis: AtomicU32`, park `Mutex`/`Condvar` | |
| Seat kick and park | `kick` `:2065`, `raise_sgi` `:2073` (`fetch_or` `Release`), `ring` `:2080`, `park` `:2088` (`Acquire` load `:2090`) | |
| `SoftKickHandle: VcpuKick`, `raise_kick_sgi` | `facade.rs:2120/2123/2132` | becomes `CarrierCpu::Kick` |
| Stop word `RunControl(AtomicU8)`: `KICK=1`, `IRQ=2`, `HANDOFF=4` | `carrick-softcpu-aarch64/src/dispatch.rs:42` | setters use `Release` `fetch_or`; take and withdraw use `AcqRel` |
| Stop word read at block entry | `dispatch.rs:815–826` (`run_inner` `:765`) | checked on every iteration, including the first block: `take(KICK)` → `Stop::Kicked` |
| `SoftAarch64Vcpu: Aarch64Vcpu`; `run_seated` | `facade.rs:2646`; `:2289` (borrows stage 2 at `:2292`) | the run call `CarrierCpu::run` wraps |
| `bring_up_with_executor` | `facade.rs:3460` (stamps `:3488–3494`, seat 0 `:3502–3504`) | |
| `add_vcpu` | `facade.rs:4355–4404` | **not** `cfg(test)`: a production `Aarch64Vmm` method whose only callers are tests (`tests/soft_seats.rs:364` and later). Seats 1..`SOFT_VCPU_MEMBERS` (`carrick-softmmu/src/retirement.rs:47`, an alias of `SERVED_TABLE_MAX_MEMBERS = 64`, `carrick-core-abi/src/mm/served.rs:18`) |
| `build_sibling_builder` / `materialize_sibling` refuse | `facade.rs:4422–4431` / `:4433–4441` | |
| `execve_rebuild` refuses | `facade.rs:4406–4414` | S7 |
| Trait implementations | `GuestVmBackend` `facade.rs:3903`; `Aarch64Vmm` `:3925`; no `Aarch64PersistentCarrier`; no `Aarch64TaskOnlyCarrier` | |
| **Stage-2 arbiter** `SeatArbiter<SoftStage2, SoftRunSeat>` | `carrick-softmmu/src/arbiter.rs:26`, held in `ExclusiveStage2` (`facade.rs:1832`) | **single borrow:** one seat runs guest code at a time. `probe` CAS `Acquire`/`Relaxed` (`:201`); release in `SeatBorrow::drop` stores `Release` under the release lock, then `notify_all` (`:126–127`); FIFO tickets taken in `borrow_when_released` and `borrow_for_run` (`:240–241`, `:265–266`); a waiting run asks the holder to hand off at its next block boundary. No `SeqCst` anywhere |

### 1.5 Where soft A64 refuses thread `clone` today

| Site | Where |
|---|---|
| `RootOnly` is published | `facade.rs:109` |
| Ring refusal: `serve_clone` checks `serves_threads()` (`personality-linux/src/abi/thread.rs:2177`), then `thread_executors() == RootOnly` → `record_decline(CloneNoExecutor)`, returns `-11` | `carrick-personality-linux/src/lifecycle.rs:1483`, `:1493`, `:1503–1506`; decline variant `abi/thread.rs:103`; unstamped page reads as `RootOnly` (`abi/thread.rs:2204–2209`) |
| Host sibling builders refuse | `facade.rs:4422`, `:4433` |
| The runner fails closed on `CloneThread`/`Fork` | `runner.rs:1878–1883` |
| Capability witness | `tests/soft_seats.rs:2013` `soft_carrier_boot_stamps_one_root_only_capability_record` (asserts `RootOnly` at `:2039`) |

The #3593 witnesses (merge `34c35b0044`, commit `014679c261`), both
`#[ignore]` and needing `CARRICK_A64_ELF`, in
`carrick-softcpu-aarch64-host/tests/boot_probe.rs`:

| Witness | Line | Today it asserts | Oracle prints |
|---|---|---|---|
| `soft_cpu_thread_clone_without_a_sibling_executor_is_a_counted_eagain` (musl `two_threads.rs`) | `:2572` | exit 11, `spawn refused errno=11`, one `CloneNoExecutor`, one ring-served `clone` (220) | `joined value=0x5a` |
| `soft_cpu_raw_thread_clone_without_a_sibling_executor_is_a_counted_eagain` (`fixtures/raw_clone_threads.rs`) | `:2610` | exit 11, `first clone=-11`, one refusal, one served `clone` | `first=0x5a joined=1 worker_ran=1` |

Helpers: `run_thread_row` `:2430`, `served_clones` `:2542`,
`only_executor_refusals` `:2552`. **#3593's description mentions a Go hello
witness (`newosproc … errno=11`). It is not on main.** The only `newosproc`
mention is a comment in `carrick-el1-linux/src/lifecycle/tests.rs:56`. S3b
adds the Go row (3.2, commit 8).

### 1.6 The ARM birth path: neutral adoption, HVF-bound materialization

1. `serve_clone` asks `native.prepare_thread_birth()` (`personality-linux/src/lifecycle.rs:1528`;
   `ThreadBirthAdmission { Unmanaged, Ready, Owned }` at `:257`). EL1 answers
   from `carrick-el1-linux/src/lifecycle.rs:370–375` through
   `native_process_runtime.rs:11628` to `prepare_native_thread_birth`
   (`native_process_runtime/thread_stock.rs:614`). With no `thread_stock`
   (`:626–627`) it returns `Unmanaged`. ARM's `admit_entry_runtime`
   (`carrick-el1-linux/src/aarch64_process.rs:680`) calls only
   `admit_fresh_root` (`:734`), so **ARM is always `Unmanaged`**.
2. Unmanaged: an empty pool waits on `CarrierDemand::ThreadStock`, served by
   `Kernel::stock_thread_births_on_demand` (`carrick-kernel/src/kernel/thread_ledger.rs:1294`).
   The pool is mapped by `carrier_lifecycle.rs:206–226`. The child slot binds
   its zone record (`lifecycle.rs:1712–1713`), and `publish_born` follows (`:1734`).
   The host ledger is `abi/thread.rs:1896/1913/1935/1973`, and the kernel side is
   `kernel/operations/thread.rs:507–531`.
3. EL1 `publish_born` (`carrick-el1-linux/src/lifecycle.rs:531`) enqueues the
   record (`:843`; `carrick-el1/src/sched.rs:594`). Because it is not
   native-owned, `needs_host_first_entry()` is true (`carrick-sched-core/src/lib.rs:1494`).
4. **Neutral adoption.** An executor's `probe_zone_runnable`
   (`carrick-runtime/src/vcpu_loop/executor.rs:1916`) takes the record and calls
   `adopt_born_record` (`:1690`, called at `:1933`, `:1981`). That calls
   `Kernel::adopt_born_thread_at_first_entry` (`:1743` →
   `thread_ledger.rs:1379`), which calls the task's
   `ThreadBirthAdoptionFactory::adopt_first_host_entry`
   (`carrick-kernel/src/kernel/thread_adoption.rs:9–27`, defaults to an error).
5. **HVF-bound materialization.** The only factory is
   `ProcessThreadAdoptionFactory` (`carrick-runtime/src/vcpu_loop/thread_adoption.rs:494–520`).
   It is installed by `bind_executable_thread_births` (`:348`), which requires
   `V: Aarch64PersistentCarrier` and `HvpatchRuntimeDirectory::carrier_tasks`
   (`:171–176`). Its only activation is `activate_hvf_born_thread`
   (`vcpu_loop/binding.rs:6845`, with `bind_hvf_thread_births` `:6823`,
   `rebind_hvf_thread_births` `:6801`, all `cfg(macos, aarch64)`). That goes through
   `adopt_thread_runtime_with_backend` (`thread_adoption.rs:660`) into
   `carrick_aarch64::task_only::{materialize_sibling_without_vcpu, attach_task_only_engine}`
   (`carrick-aarch64/src/task_only.rs:752`, `:841`). Both need
   `Aarch64TaskOnlyCarrier` (`task_only.rs:90`), implemented only by
   `HvfAarch64Vmm` (`hvf_aarch64_engine.rs:2458`). Elsewhere the result is
   `unsupported_born_adoption` (`thread_adoption.rs:769`): "born adoption
   requires HVPatch hardware backend" (`:782`).
6. `exit_adoptions` (`carrick-sched-core/src/lib.rs:2160`, counted at
   `vcpu_loop/zone.rs:505–509`) counts hand-backs at exit, not first-entry
   births. Use the adoption receipts, not this counter, in witnesses.

## 2. Design decisions for S3b

### 2.1 `ArmedKick` lives in `carrick-hal`; `CarrierCpu::run` takes it

`ArmedKick<C: CarrierCpu>` sits beside `CarrierCpu` in `carrick-hal/src/carrier.rs`
(S3a branch `:232`). S3b changes `run(&mut self)` to
`run(&mut self, armed: &ArmedKick<Self>)` on the trait and on its two S3a
implementors (KVM, soft x86). The idle lane gets the same token
(`ArmedKick::arm_idle`), so disarm 5 (`cpl0.rs:1928`) is also a `Drop`.

The token is sealed per #3503:
- private fields, no `Clone`, no public constructor except `arm`/`arm_idle`;
- a `compile_fail,E0451` doctest for a struct literal;
- a `compile_fail,E0061` doctest for `run` without a token.

**Ordering.** `arm` = `C::arm_run_kick`, then `fence(SeqCst)`. The kicker
side's publish of a reason must also be followed by a `SeqCst` fence (or be a
`SeqCst` RMW) before it delivers the kick. Today the soft A64 seat uses only
`Release`/`AcqRel` (1.4), which is not enough for the store→load pattern on a
weakly ordered host (risk R2).

### 2.2 The executor's ISA and seat hooks

`CarrierExecutor<C: CarrierCpu, B: IsaTaskBinding>` is
`Cpl0PersistentExecutor` with its x86 calls moved behind two hook traits. It
moves (`git mv` of `executor/cpl0.rs` to `executor/carrier.rs`, then the x86
part back out), so blame follows the code:

- **`CarrierSeat`**, implemented by x86's `ProductionCpuLease` and soft A64's
  seat:
  - `claim(slot)`, `can_save_loaded_leader`;
  - the idle peer (`is_idle_peer_slot`, `run_idle_peer`, the idle audits);
  - `reset_for_shutdown`.
- **`IsaTaskBinding`**: `load_identity`, `validate`, image load and save,
  `exec_successor`, and an optional `IsaExitService` for the
  physical-doorbell exits (x86 root fork seed and root exec; none on soft A64
  in S3b).

**Decision (reversible):** the hooks are two traits, not one. *Alternative:*
fold `CarrierSeat` into `CarrierCpu`. That would push x86 lease custody into
`carrick-hal`, which S3c may still want, so wait for it.

### 2.3 Where soft A64 joins `carrick-runtime`

`carrick-runtime` does not depend on `carrick-softcpu-aarch64-host` today. The
executor module compiles only on Linux x86_64 (`executor.rs:41`). Soft A64
needs Linux aarch64 (`carrick-softcpu-aarch64-host/src/lib.rs:33`; the hosted
lane is `ubuntu-24.04-arm`, `.github/workflows/soft-a64-dispatch.yml:66`).

**Decision (reversible):** `carrick-runtime` gains a
`cfg(all(target_os = "linux", target_arch = "aarch64"))` dependency on the
soft host crate. The shape matches how it already depends on `carrick-vmm-kvm`.
`CarrierExecutor` compiles on Linux of both ISAs and, for `cross-check-macos`,
on macOS. *Alternative:* move the executor into a lower crate. That
contradicts note 2.1 (executor in `carrick-runtime`) and is a larger move.

This changes `Cargo.toml` for `carrick-runtime` only (not the root manifest,
not `conformance-probes/`). Run `cargo fetch --locked --manifest-path
fuzz/Cargo.toml` and commit `fuzz/Cargo.lock` if it moves.

### 2.4 Seat count for S3b: one

S1's topology answers one CPU for soft A64 (`per_vm_vcpu_max = 1`). S3b keeps
that and publishes `RingScheduled` with **one seat**. Threads run as ring
tasks that the in-guest scheduler multiplexes on slot 0. Slot 0's executor
adopts births (1.6), and EL1 timer preemption shares the seat.

Why not more seats now: soft seats share one stage 2 through the
single-borrow arbiter (1.4), so a second seat adds a host thread but no guest
parallelism. A second seat also needs the slot-0-only assumptions in
`SoftStoppedSlot` (`runner.rs:396–408`, fixed SGI target, no-op
`prepare_driver`) generalized. That work is a follow-up slice, and its
witness is two seats both making progress under load. *Alternative:* raise
`per_vm_vcpu_max` to the host CPU count now. It is reversible, but it widens
S3b's witness population and buys no parallelism.

### 2.5 Birth materialization goes through the ARM binding, not HVF

`bind_executable_thread_births` (`thread_adoption.rs:348`) is generalized off
`Aarch64PersistentCarrier` and `HvpatchRuntimeDirectory` onto a
`BornThreadMaterializer` that the ARM `IsaTaskBinding` provides. Soft A64
implements it by implementing `Aarch64TaskOnlyCarrier` (`task_only.rs:90`, a
neutral trait in `carrick-aarch64`) for `SoftAarch64Vmm`, using its seats.

HVF keeps its `cfg(macos, aarch64)` wiring (`binding.rs:6801–6870`). It is
compile-checked only until S3c moves it onto the same materializer. S3b
moves no HVF logic. It extracts the ISA identity checks HVF already shares
(1.2, rows marked S3b), so no HVF test is stranded.

**Rejected route** (C3's route 2 on #3352): ARM admits its own thread stock,
so births become native-owned, as on x86. That needs a carrier-retained
`[leader + THREAD_POOL_ENTRIES]` control slab for the ARM root, an ABI and
layout change, and it moves the mechanism's owner. Hard to undo, so it is
not taken here. The director can rule otherwise.

## 3. Ordered commit plan

Prerequisites: S1 (#3598) and S3a (#3628) on main. S2 is not required: the
`RootOnly` refusal S3b flips is already on main (`lifecycle.rs:1503–1506`).
Each commit is red-first where it claims behaviour. A pure move is witnessed
by the existing population staying green, plus a mutant the moved witness
kills.

Venues: **KVM** = KVM x86 in the worker VM; **SX** = soft x86 (hosted Linux);
**SA** = soft A64 (hosted Linux arm64, via `soft-a64-dispatch.yml`);
**HVF** = `just cross-check-macos` compile only (per #231).

| # | Commit | Moves (never copies) | Deletes | Witness (red first) | Runs on |
|---|---|---|---|---|---|
| 1 | `feat(carrier): arm guest entry through a linear ArmedKick` | adds `ArmedKick` to `carrick-hal/src/carrier.rs`; `CarrierCpu::run` takes `&ArmedKick<Self>`; the KVM (`carrick-vmm-kvm/src/carrier_cpu.rs`) and soft x86 (`carrick-vmm-soft/src/backend.rs`) implementors are updated | disarms 1–4 (`cpl0.rs:1447/1463/1470/1475`) become token drops; `arm_loaded_kick` routes through the token | **Executor-level kick between arm and entry (3.1)**, new, on KVM and SX. S3a's CPU-level witnesses (`kvm_x86_armed_kick_before_entry_retires_nothing`, `soft_x86_armed_kick_before_entry_retires_nothing`) keep passing. Doctests `compile_fail,E0451` and `compile_fail,E0061` | KVM, SX; HVF compile |
| 2 | `refactor(executor): arm the idle lane through ArmedKick` | `arm_guest_idle`/`disarm_guest_idle` → `ArmedKick::arm_idle` | disarm 5 (`cpl0.rs:1928`) | the existing idle-lane population on KVM, including the idle-lane budget witnesses updated by `3260516d00`; mutant: drop the idle arm → the idle kick witness hangs to its bound | KVM, SX |
| 3 | `refactor(executor): generalize the cpl0 executor into CarrierExecutor` | `git mv executor/cpl0.rs executor/carrier.rs`; x86 calls move behind `CarrierSeat`, `IsaTaskBinding` and `IsaExitService` (2.2) into `executor/carrier/x86.rs`; the `Cpl0TaskBindingDirectory` alias (`cpl0.rs:2231`, already `TaskBindingDirectory<Cpl0TaskBinding>`) is dropped; gate widened to Linux of both ISAs plus a macOS compile | `Cpl0PersistentExecutor` and `Cpl0PersistentExecutorFactory` as named types (no alias); `prepare.rs:705` names `CarrierExecutorFactory<KvmSeat, X86Binding>` | the existing KVM x86 executor population, base vs head: same tests started and finished (`just test-kvm`); the soft x86 sibling rows. Kill check: the commit-1 witness still kills its mutants | KVM, SX; HVF compile |
| 4 | `refactor(binding): extract the ARM IsaTaskBinding from HvpatchTaskBinding` | ARM identity, image and COW hooks (1.2 rows marked S3b) from `continuation/quantum.rs` into `executor/carrier/aarch64.rs`; `HvpatchTaskBinding` composes it; `retarget_loaded_task`/`validate_loaded_hardware_identity` (`backend.rs:1497/1564`) call it | the inline checks in `quantum.rs:299–319`, `:550–575`, `:440` | **Moved tests (rule 16):** every test of the moved checks runs on Linux. Candidates to enumerate with a `cfg` census of `executor/tests.rs`: `exec_replacement_keeps_worker_identity_and_swaps_thread_mm_asid_binding` (`:4668`), `worker_hardware_identity_is_create_owned_across_idle_load_save_and_shutdown` (`:4874`), `mismatched_hardware_identity_fails_exact_loaded_claim` (`:6165`), `ordinary_task_load_never_performs_an_asid_invalidation` (`:6271`). Add a hosted ARM identity row: a TTBR1 mismatch with an asymmetric high-bit value (`0x8000_0000_0000_1000` against `0x0000_0000_0000_1000`) is refused; mutant: compare only the low 32 bits | Linux unit; HVF compile |
| 5 | `feat(softcpu): implement CarrierCpu on a soft A64 seat` | `SoftA64Cpu` over `SoftAarch64Vcpu` (`facade.rs:2646`): `Kick = SoftKickHandle` (`:2120`); `run` = `run_seated` (`:2289`); `arm_run_kick` binds the executor's kick handle to this seat's `RunControl` and fences; `disarm` unbinds and withdraws `KICK` | — | CPU level, mirroring S3a: `soft_a64_armed_kick_before_entry_retires_nothing` in `carrick-softcpu-aarch64-host/tests/soft_seats.rs`. Arm, kick from a second thread, `run` must return `Kicked` with `PC` and `X0..X30` equal to the loaded image. Mutant: `arm_run_kick` a no-op → the guest runs and the PC moves | SA |
| 6 | `feat(runtime): run soft A64 in the executor pool` | the root path of `run_single_process` (`runner.rs:957–1281`) and `SoftZone` (`:368`) become `CarrierExecutor<SoftA64Cpu, A64Binding>::create`/`load` for slot 0; `SoftStoppedSlot` serves the pool; `carrick debug soft-run` calls the pool entry; `SoftCarrierLease` moves into soft carrier creation (R4) | `run_single_process`, `drive_single_process_engine`, `drive_single_process_syscalls` and the fail-closed arm (`runner.rs:1878–1883`) | every existing `boot_probe.rs`/`soft_seats.rs` row, re-pointed at the pool entry. Same population base vs head, including both #3593 witnesses (still `EAGAIN`: the profile is still `RootOnly`). **Executor-level kick between arm and entry on SA (3.1)** | SA |
| 7 | `feat(runtime): adopt host-owned thread births on soft A64 seats` | `bind_executable_thread_births` (`thread_adoption.rs:348`) generalized onto `BornThreadMaterializer` (2.5); `Aarch64TaskOnlyCarrier` implemented for `SoftAarch64Vmm`; `build_sibling_builder`/`materialize_sibling` (`facade.rs:4422/4433`) route to it | the two refusing sibling builders; `unsupported_born_adoption` on Linux aarch64 | component witness through the production `probe_zone_runnable` → `adopt_born_record` → `adopt_born_thread_at_first_entry`: a published host-owned birth on the soft carrier gets a zone record and an adoption receipt. Red on base: `unsupported_born_adoption` | SA; HVF compile |
| 8 | `feat(softcpu): publish RingScheduled on soft A64` | the soft profile's `executors` → `RingScheduled` (S1's `SoftArmCarrier`); one seat (2.4) | the `RootOnly` stamp at `facade.rs:109`; `soft_carrier_boot_stamps_one_root_only_capability_record` is rewritten to assert `RingScheduled` | **The guest-visible win (3.2).** Red on base (`EAGAIN` / exit 11), green after, and with commit 7 reverted it hangs to `TWO_THREAD_BOUND` with C3's census (slot 0 `IdleWfi`, no born record) | SA |

Commits 1–3 can land as their own PR if review prefers. They are the
x86-only half of the executor, and each stands alone. Commits 5–8 need 3.
Commit 8 must come after 6 and 7 (C3's hang).

### 3.1 The kick-between-arm-and-entry witness, on three backends

One test shape, run through the production executor (`CarrierExecutor::run_until_boundary`),
not a helper:

1. Boot the production carrier and load the root. The guest spins on a
   progress marker it increments.
2. A pause point after `ArmedKick::arm` and before `run`: today's
   `kvm-pool-test-control` hook (`cpl0.rs:1438`), renamed
   `carrier-pool-test-control`. It changes no path, it only holds the
   executor.
3. While it is held, a second thread publishes need-resched for the slot,
   fences, and kicks through the production `hardware_kick` path.
4. Release. The entry must return `Kick`, and the progress marker must be
   unchanged (no EL0/CPL3 instruction retired).

Mutants, each of which must hang to the witness's bound:
- (a) remove the arm;
- (b) move the arm after the final checks;
- (c) (soft A64) arm without the `SeqCst` fence. Under `CARRICK_ALLOW_LOAD=1`
  on the hosted arm64 runner this should lose the kick in some runs; report
  the population, not one run.

Names:
- KVM: `kvm_x86_executor_kick_between_arm_and_entry_exits_before_guest`, in
  `carrick-vmm-kvm/tests/cpl0_initial_mm.rs`;
- soft x86: `soft_x86_executor_kick_between_arm_and_entry_exits_before_guest`,
  in `carrick-vmm-soft/tests/soft_siblings.rs`;
- soft A64: `soft_a64_executor_kick_between_arm_and_entry_exits_before_guest`,
  in `carrick-softcpu-aarch64-host/tests/soft_seats.rs`.

A loom model of the arm/fence/check against publish/fence/kick runs beside
them. `carrick-runtime` already has a `loom` feature (`vcpu_loop/mod.rs:74`).

### 3.2 The first guest-visible win (commit 8)

| Row | Fixture | Before (base) | After | Mutant (commit 7 reverted) |
|---|---|---|---|---|
| musl `pthread_create` + `join` | `boot_probe.rs:2572` (renamed `soft_cpu_thread_clone_runs_on_a_ring_seat`) | exit 11, `spawn refused errno=11` | exit 0, `joined value=0x5a`, zero `CloneNoExecutor` | hangs to `TWO_THREAD_BOUND`; census printed |
| raw `clone` + `CLONE_CHILD_CLEARTID` futex join, a non-last thread's raw `exit`, `exit_group` with a running worker | `boot_probe.rs:2610` (renamed `soft_cpu_raw_thread_clone_runs_and_joins_on_a_ring_seat`) | `first clone=-11` | `first=0x5a joined=1 worker_ran=1` | hangs |
| Go hello (new) | the Go hello fixture built by `scripts/build-go-fixtures.sh` | exit 2, `newosproc … errno=11` | oracle output, exit 0 | hangs |

Each row compares against the native arm64 oracle, as the #3593 rows already
do. The futex wake is witnessed by the raw row's `CLONE_CHILD_CLEARTID`
join (the kernel's clear-and-wake on thread exit). If the Go row needs an
oracle the code PR can't carry, it becomes a `follow-up` issue (lane rule 3),
not a probe.

`ISA witnesses` line for the code PR:
`arm=crates/carrick-softcpu-aarch64-host/tests/boot_probe.rs::soft_cpu_thread_clone_runs_on_a_ring_seat, crates/carrick-softcpu-aarch64-host/tests/soft_seats.rs::soft_a64_executor_kick_between_arm_and_entry_exits_before_guest; x86=crates/carrick-vmm-kvm/tests/cpl0_initial_mm.rs::kvm_x86_executor_kick_between_arm_and_entry_exits_before_guest, crates/carrick-vmm-soft/tests/soft_siblings.rs::soft_x86_executor_kick_between_arm_and_entry_exits_before_guest`.
The boot-probe rows are `#[ignore]` today (they need `CARRICK_A64_ELF`). The
code PR either un-ignores them in the hosted soft lane or names a
non-ignored component witness from commit 7 instead.

### 3.3 Backends reached

| Backend | S3b | Why |
|---|---|---|
| KVM x86 | yes: commits 1–3 | runs `CarrierExecutor` |
| soft x86 | yes: commits 1–3 | runs `CarrierExecutor` |
| soft A64 | yes: commits 4–8 | joins the pool; threads run |
| HVF | compile only | S3c moves `HvpatchPersistentExecutor` with its tests (note section 3). S3b touches only the shared ARM identity extraction (commit 4) and the materializer seam (commit 7); `cross-check-macos` on every commit that renames or moves a public item |
| KVM ARM, bhyve, NVMM | no | not reachable from `prepare` (`carrick-kernel/src/page_profile.rs:20–23`) |

## 4. Risks and unknowns

- **R1. Seat count against S1's topology.** S1 answers one CPU
  (`per_vm_vcpu_max = 1`). `add_vcpu` can seat 64. With `RingScheduled` and
  one seat:
  - the guest sees one CPU (`sched_getaffinity`, `/proc/cpuinfo`);
  - Go sizes `GOMAXPROCS` from that.

  This is consistent, not a mismatch. The risk is a guest thread that
  spin-waits on another thread with no syscall. It needs EL1 timer preemption
  on slot 0 to make progress. Soft A64 has the vtimer (`soft_seats.rs:322`
  `program_idle_wait`), but preemption under `RingScheduled` on soft has no
  witness yet. Commit 8 adds a spin-join row if Go hello shows the need.
  Raising the count is the follow-up of 2.4.
- **R2. Memory ordering for `ArmedKick` on the soft CPU.** The soft stop word
  and the arbiter use only `Release`/`Acquire`/`AcqRel` (1.4). The arm
  protocol is a store→load pair on each side (armed then check reasons;
  reason then check armed). On AArch64 hosts, which reorder that pair, it
  needs a `SeqCst` fence on both sides. The hosted runner is arm64, so this
  is live, not theoretical. Covered by mutant (c) in 3.1 and the loom model.
  KVM's `immediate_exit` path is ordered by the signal and ioctl, so x86
  hides the bug. That is why soft A64 is the venue that has to show it.
- **R3. Kick latency on the soft seat.** "Return before any guest
  instruction retires" holds because `run_inner` checks `KICK` before the
  first block (`dispatch.rs:815–826`). A kick that lands mid-block waits until
  the block ends. The bound is the block quantum (`DEFAULT_BLOCK_QUANTUM`,
  `facade.rs:92`), not one instruction. The note's contract asks only about the
  not-yet-entered case, so this is acceptable. Don't overclaim it in the PR.
- **R4. `SOFT_CARRIER_ACTIVE` cannot be deleted.** The note's S3b row says
  "deletes `SOFT_CARRIER_ACTIVE`". The flag guards the process-global
  `EL1_REGION_HOST_PTR` (`carrick-el1-abi/src/lib.rs:4116`) and the IPC
  window (`:4293`), which exist once per host process (HVF has the same
  one-VM-per-process fact). S3b moves the lease from the runner into soft
  carrier creation, where it lives for the carrier's life. It is the soft
  counterpart of 2.8's VM capacity, not a second mechanism. Removing it
  would need a per-carrier aperture, which is out of scope.
- **R5. HVF wiring stays cfg-gated** (`binding.rs:6801–6870`) until S3c.
  Commit 7's materializer seam must keep `activate_hvf_born_thread`
  compiling, so run `cross-check-macos` early on that commit. The HVF
  behaviour is unchanged and not run (HVF CI is off). The director's
  transitional carrick-m4 run covers it.
- **R6. Commit 4 moves code whose tests are partly HVF-gated.** The
  identity tests in `executor/tests.rs` around `:4058–6300` share a file
  with `cfg(macos, aarch64)` fixtures. Commit 4 must census which tests
  cover the moved checks and make each run on Linux (rule 16). A test that
  cannot be ported keeps its logic in HVF until S3c.
- **R7. S3a deviations S3b inherits** (#3628 body): it keeps `TrapError`/`VcpuExit`
  and `read_image`/`write_image`, and leaves `ArmedKick` to S3b. S3b keeps
  those names and only changes `run`'s signature. S3a's `CarrierBackend`
  (`carrick-hal/src/carrier.rs:69` on its branch) lacks S1's `PROFILE`
  constant (`facade.rs:95` on S1). S3a must rebase onto S1's final head
  before S3b starts.
- **R8. The executor gate widens to Linux aarch64.** That compiles
  `CarrierExecutor` into a target where no runtime executor built before.
  Expect `cfg` fallout in `executor.rs`, `pool.rs` and `prepare.rs`. Budget
  for it in commit 3, and run `just check-linux` for aarch64 as well as
  x86_64.

### Note text that doesn't match the code

| Note says | Code says |
|---|---|
| S3b "deletes … `SOFT_CARRIER_ACTIVE`" | it guards process-global state; S3b moves it (R4) |
| S3b "deletes … the five hand-written disarms" (implicitly soft's) | the five are the x86 executor's (`cpl0.rs:1447/1463/1470/1475/1928`); soft arms nothing |
| 2.3.1: soft A64 "armed" is "the seat's stop word, read by the block runner at entry", new in S3b | the stop word and its entry read already exist (`dispatch.rs:42`, `:815–826`). What is new is binding the executor's kick handle to the seat, plus the fence |
| S3b makes threads run by joining the executor | it also needs the host-owned birth materializer (1.6, commit 7); without it the flip hangs (C3 on #3352) |
| `HvpatchTaskBinding` at `binding.rs:124` | defined at `continuation/quantum.rs:260`; `binding.rs:124` is its trait impl |
| `Cpl0PersistentExecutor` runs over `CarrierCpuBackend` | it runs over the sealed `CarrierCpuIo` through `ProductionCpuLease` |
| soft runner fails closed at `runner.rs:1911–1916` | `runner.rs:1878–1883` |
| `add_vcpu` "works but is test-only" | a production method with only test callers (`facade.rs:4355`) |
| `ArmedKick` arrives with S3a's `CarrierCpu` | S3a deferred it to S3b (#3628) |

### For the director

- **#3352 is closed** (2026-12-04 08:27Z). This plan targets its acceptance
  (soft go-hello's threads run). Reopen it, or name the issue the S3b code PR
  closes.
- **Birth route (2.5).** The plan takes route 1 (generalize host adoption).
  Route 2 (ARM native thread stock) is a layout and ownership change and is
  yours to call.
- **One seat (2.4).** This is reversible. The plan widens it in a follow-up
  slice.
