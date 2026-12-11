# Soft A64 guest threads through the shared executor (#3901, #1236 M2)

Status: design, ahead of the code in the same PR. It continues
[`s3b-plan.md`](s3b-plan.md): that plan's commits 1 to 6 are on main (#3689,
#3794, #3801, #3839), and this note covers what is left of its commits 7 and
8, with one finding the plan did not have (section 2.3).

All `file:line` references are at `origin/main` `952dcf8dc` under `crates/`.

## What this delivers

Soft A64 publishes `ThreadExecutors::RootOnly`, so a thread `clone` is a
counted `EAGAIN` and every Go program exits 2 at `newosproc` (#3897). After
this work a born thread on soft A64 gets its own task binding in the shared
`CarrierExecutor` pool and takes turns on the carrier's one seat with its
siblings. There is no soft-only thread mechanism: births are adopted by the
executor's existing zone probe, waits use the existing zone-wait
continuation, and the seat is the existing `CarrierSeat`.

## 1. Existing-mechanism inventory

### 1.1 How each carrier gives a born thread an executor

| Carrier | Profile | Who owns a birth | Where the thread runs | Code |
|---|---|---|---|---|
| KVM x86, soft x86 (CPL0) | `RingScheduled` | **native**: the root admits a thread stock (`carrick-x86-cpl0/src/native_process.rs:254` `admit_root` → `admit_thread_stock`), so `prepare_native_thread_birth` (`carrick-el1-linux/src/native_process_runtime/thread_stock.rs:613`) answers `Ready` | as a ring task **inside the leader's lease**. No second `Cpl0TaskBinding` exists: bindings are made only for the root (`carrick-runtime/src/prepare.rs:953`) and at exec (`executor/cpl0.rs:1436`) | `executor/cpl0.rs:806` |
| HVF, KVM ARM (EL1) | `Siblings` | **host** (`Unmanaged`: ARM's `admit_entry_runtime` admits no stock) | on its own host task, loaded on any executor's vCPU slot | `vcpu_loop/thread_adoption.rs`, `vcpu_loop/zone.rs` |
| Soft A64 (EL1) | `RootOnly` | refused before any birth (`carrick-personality-linux/src/lifecycle.rs:1537`) | nowhere | `carrick-aarch64/src/vmm.rs:101` (the trait default the soft VMM inherits) |

Soft A64 runs the ARM EL1 image, so its births are host-owned, as on HVF.
The x86 route (a native thread stock for the ARM root) was rejected in
s3b-plan 2.5: it needs a carrier-retained control slab, an ABI and layout
change. That ruling stands here.

### 1.2 The shared path a host-owned birth takes (all neutral, all on main)

1. `serve_clone` claims a pool identity, binds the child's zone record and
   calls `publish_born` (`carrick-el1-linux/src/lifecycle.rs:531`). The
   record is not native-owned, so `needs_host_first_entry()` is true
   (`carrick-sched-core/src/lib.rs:1501`) and EL1 queues it as a
   `ServiceHead::FirstEntry` for the slot's executor.
2. The Kernel reserves the birth's runtime capacity at claim time: the
   task's `ThreadBirthAdoptionFactory::reserve`
   (`carrick-kernel/src/kernel/thread_adoption.rs:9`, called from
   `thread_ledger.rs:502`).
3. An executor with no task asks `next_runnable`
   (`carrick-runtime/src/vcpu_loop/executor.rs:1784`). It is generic over
   `PersistentExecutor`, and it probes the zone whenever the backend names a
   zone slot. `CarrierExecutor::zone_slot` forwards the seat's
   (`executor/carrier.rs:1194`), and the soft seat names slot 0
   (`executor/carrier/soft_a64.rs:348`).
4. `probe_zone_runnable` (`executor.rs:1943`) takes the service head. A
   `FirstEntry` goes to `adopt_born_record` (`:1695`), then
   `Kernel::adopt_born_thread_at_first_entry` (`thread_ledger.rs:1379`),
   then the task's factory: `adopt_first_host_entry(context, reservation,
   frame, before_publish)`.
5. A woken zone record that is ready at EL0 is `adopt_zone_handback`; a
   service record is `take_zone`. Both hand the executor a
   `RunnableThread` to load.

### 1.3 Binding, submission and activation (neutral, on main)

`TaskBindingDirectory::prepare_submission` (`executor/binding.rs:802`)
already takes `TaskSubmissionShape::ProcessBirth(ProcessBirthSubmission)`.
The sequence the root uses in `assemble_carrier_root_pool`
(`executor/carrier.rs:463`) is the one a born thread needs:
`publish_initial_task_state_gated` → build the binding →
`prepare_submission` → `take_opened_start_gate` →
`TaskActivationProof::validate` → `PreparedTaskSubmission::activate`.
HVF's `activate_hvf_born_thread` (`vcpu_loop/binding.rs:6845`) runs the same
six steps around its HVF backend state.

### 1.4 Sharing the mm, and TLB shootdown

- **mm.** A thread binding has its process's `TaskLoadIdentity` (MM id and
  ASID generation). `SoftA64Task` already carries the `ThreadKey` beside the
  identity so that two threads of one address space are different tasks
  (`soft_a64.rs:74`). The soft engine owns its one stage 1
  (`Aarch64LoadIdentity::engine_owned_stage1`), so a sibling load installs
  no new roots.
- **Stage-1 invalidation.** One seat means one TLB. A guest `TLBI` is
  absorbed with a local flush (`carrick-softcpu-aarch64/src/dispatch.rs:1087`),
  and a load of another thread of the same MM changes no translation. No
  cross-seat shootdown exists or is needed until a second seat is added
  (`carrick-softmmu/src/retirement.rs` already has the domain-member
  mechanism for that slice).
- **x86 for comparison:** `carrick-el1/src/isa/x86/interrupt.rs:147`
  (`publish_root_request`, `service_shootdowns`).

### 1.5 Futex wakes and signals across seats

- **A wait the host serves** (a forwarded futex): `block_bound_forward`
  (`executor/carrier/forward.rs:674`) parks the task on its owned
  continuation with the binding's futex table and releases the seat. The
  waker's dispatch readies the continuation and the scheduler queues the
  lease. Today each `SoftA64TaskBinding` makes its own `FutexTable`
  (`soft_a64.rs:537`), which is wrong for two threads: section 2.2.
- **A wait EL1 serves in ring** (the common futex path): EL1 parks the
  caller's zone record. A wake by a sibling at EL0 is served in ring too;
  EL1 either switches the woken record in itself or, for a record whose
  host task has settled into a zone wait, publishes its handback
  (`el1_zone::hand_back`, `carrick-kernel/src/el1_zone.rs:1534`; the
  forward core's `ZoneFutexWoken` arm, `forward.rs:185`).
- **Signals.** The loaded lane publishes host signal ingress per boundary
  (`IsaExitService::publish_ingress`), keyed by the loaded binding's
  context. A thread-directed or group signal to a parked thread readies its
  continuation through the Kernel's readiness, as for the root.

### 1.6 What a thread's own executor does when EL1 parks it (HVF only today)

This is the mechanism the soft seat lacks. On HVF,
`ProductionHvpatchLoopJob::reconcile_zone_exit` (`vcpu_loop/zone.rs:447`)
settles every exit through the neutral `settle_zone_exit`
(`carrick-kernel/src/dispatch/carrier_loop.rs:1052`) and handles all of its
answers:

| `ZoneExitSettlement` | Meaning | HVF job |
|---|---|---|
| `Released`, `Held{None, None}` | the loaded thread exited to the host | handle the exit |
| `Held{None, Some(own)}`, `Requeued{own}` | the vCPU idled with the loaded thread parked in the zone | `zone.unhome`, then `settle_into_zone` (`zone.rs:676`): a `BlockedContinuation::from_zone_park` over a `ZoneSave{base, record, GuestRecord}`. The seat is released; the task's registers live in the record |
| `Held{Some(current), own}` | EL1 switched another thread in and that one exited | write its live context into its record, `handback_current`, `owe_adoption`; the loaded thread settles into its zone wait as above |

A zone-parked task is loaded again from `TaskCpuResidency::Zone` through the
neutral `materialize_zone` (`executor/residency.rs:139`).

## 2. What soft A64 lacks

### 2.1 No adoption factory

The only `ThreadBirthAdoptionFactory` is `ProcessThreadAdoptionFactory`
(`vcpu_loop/thread_adoption.rs:210`), built around the HVPatch runtime
directory and an `Aarch64PersistentCarrier`. A soft root's task has none, so
step 4 of 1.2 would answer "born thread lost adoption factory".

### 2.2 The seat and its zone name only the root

| Site | Root-only assumption |
|---|---|
| `SoftZone` (`carrick-softcpu-aarch64-host/src/runner.rs:296`) | one `MmExecutorParticipation`, one registry tid, both the root's |
| `SoftZone::occupy_task_slot(root)` (`:591`), `run_guest(root)` (`:452`) | the stopped-slot publication and the guest entry name the root's serial; `soft_a64.rs:303` and `:597` pass the carrier's `root`, not the loaded task |
| `SoftA64TaskBinding::new` (`soft_a64.rs:508`) | a private `FutexTable` per binding |
| `SoftA64ExitService::service_idle_stop` (`soft_a64.rs:1119`) | refuses a native syscall on the idle peer |

### 2.3 The seat never releases a thread EL1 parked (the finding)

`SoftZone::settle_exit` (`runner.rs:470`) accepts two settlements and
refuses the rest as "a state its single executor cannot own". For
`Held{None, Some(own)}` the soft service returns the vCPU to EL1's idle
entry and **keeps the task loaded** (`idle_parked`, `soft_a64.rs:772`).
That is correct for one root: nothing else can use the seat. With two
threads it is a deadlock: thread B parks in a ring futex wait, the seat
stays B's, `can_save_loaded_leader` answers false, and thread A, runnable on
the host queue and the only one that can wake B, never loads.

So publishing a non-`RootOnly` profile with only an adoption factory turns
the prompt `EAGAIN` into a hang at the first ring wait with a runnable
sibling. The zone-wait half of 1.6 has to move onto the carrier seat first.

## 3. Design

### 3.1 Decisions

1. **Births stay host-owned and are adopted by a neutral factory.**
   `CarrierThreadBirths<S, B>` in `executor/carrier/births.rs` implements
   `ThreadBirthAdoptionFactory` over the pool's scheduler, its
   `TaskBindingDirectory<B>` and a `bind` closure, using only the calls of
   1.3. It is generic in the seat and binding, so every `CarrierExecutor`
   carrier whose births are host-owned uses it. The born thread's first
   image comes from the root's published image and the born frame through
   the existing `ProcessThreadCpuTemplate` / `ProcessThreadCpuReservation::for_born`
   (`thread_adoption.rs:112`), reused in place: the HVF factory and this one
   call the same derivation.
2. **One seat.** `per_vm_vcpu_max` stays 1 (s3b-plan 2.4). The pool runs
   one bound worker; threads take turns on slot 0.
3. **The profile becomes `Siblings`,** not `RingScheduled` as s3b-plan 2.4
   wrote. `Siblings` is what the type says of host-owned births ("one
   executor is constructed for every born thread": here, one executor
   binding), and it is what HVF and KVM ARM publish for the same EL1 image.
   `RingScheduled` names CPL0's native-owned ring tasks. The only reader is
   the `RootOnly` refusal, so the choice is reversible. *Alternative:*
   `RingScheduled`, if the director wants the name to follow "one seat".
4. **The zone wait and native-service boundaries are built from the shared
   ARM pieces.** The arms of 1.6 are ARM EL1 logic, not HVF mechanics:
   - `vcpu_loop/zone.rs::handback_switched_current` handles
     `Held { current: Some(current), own }` for both HVF and soft A64: it
     settles the EL1 boundary, saves `current`'s live EL0 context into its
     zone record, hands it back, and owes its adoption before `own` parks.
   - `vcpu_loop/zone.rs::park_zone_futex_record` handles host-served
     `DispatchOutcome::ZoneFutexWait` (non-PRIVATE futex waits) for both HVF
     and soft A64 over the shared `ZoneTables` futex buckets, backed by
     `Aarch64Vmm::translated_atomic_load_u32` /
     `translated_atomic_compare_exchange_u32` on the soft VMM.
   - `vcpu_loop/executor/carrier/aarch64.rs::zone_wait_ending` and
     `zone_wait_return` translate a resumed zone record's `Handback` into
     its return value for both HVF and soft A64.
   - `carrick-aarch64::persistent::RetainedNativeService` serves EL1
     `ServiceOperation::CarrierWork { demand: ThreadStock }` and `Entropy`
     notices on stopped slot 0 through the shared `finish_native_service`
     path, and `SoftSeatCarrier::publish_thread_lifecycle` binds the newly
     stocked birth controls into the dynamic metadata aperture.
   - `SoftZone::vacate_task_slot` and `SoftZone::run_idle` publish `mm = 0`
     on slot 0 (matching `HvpatchPersistentExecutor::wait_in_guest`) so
     `probe_zone_runnable` adopts queued host-owned records instead of
     looping in EL1's idle entry, and `SoftAarch64Vcpu::run_seated` delivers
     owed reschedule SGIs and unmasks EL0 IRQs (matching HVF's run loop) so
     a spinning sibling yields on its slice timer.
   - `SoftA64SeatFactory` registers a combined `HandbackPublisher` that
     wakes both `SingleCarrierHandbackWait` (synchronous owner-memory fault
     waits) and `Scheduler::publish_zone_handback` / `poke_executor_control`.
   - **Staged:** a thread parked with an object operation in custody (a ring
     pipe or socket wait) and the process's sole thread keep the seat on the
     idle entry (`SoftZone::serve_idle_exit`); moving `resume_ipc_operation`
     out of `ProductionHvpatchLoopJob` is a follow-up.
5. **The process's threads share one futex table,** owned by the pool's
   shared service state and handed to each binding.
6. **Non-last raw `exit(2)` retires only the calling thread.** When
   `sys_exit` runs without a legacy host `ThreadCtx` (shared carrier pool),
   it inspects the shared `Lifecycle::live_is_sole_uncontested()` count and
   returns `DispatchOutcome::ThreadExit` -> `ForwardDisposition::ThreadExit`,
   which clears and futex-wakes `clear_child_tid` in the MM's
   `FutexQueueAuthority` and calls `Kernel::exit_thread` without ending the
   process.

### 3.2 A sibling seat's life: one owner per transition

`Born → Adopted → Runnable → Loaded → {ZoneParked, HostBlocked, Preempted}
→ Runnable … → Exited`, plus `Reaped` by `exit_group`.

| Transition | Trigger | Owner (the one place that performs it) |
|---|---|---|
| — → **Born** | `clone` served in ring | EL1 `serve_clone` → `publish_born`; the Kernel ledger reserves adoption capacity (`CarrierThreadBirths::reserve`) |
| Born → **Adopted** | the seat's executor has no task and probes the zone | `probe_zone_runnable` → `adopt_born_record` → `CarrierThreadBirths::adopt_first_host_entry`: publishes the first image, prepares the `ProcessBirth` submission, frees the first-entry record (`before_publish`), then activates |
| Adopted → **Runnable** | activation | `PreparedTaskSubmission::activate` (the scheduler's publication) |
| Runnable → **Loaded** | the worker takes the row | `CarrierExecutor::load` → `SoftA64TaskBinding::load_image`: the engine takes the image; `SoftZone::occupy_task_slot(thread)` publishes the stopped slot under that thread's serial and participation |
| Loaded → **Preempted** → Runnable | `need_resched` at a boundary where the image is the leader's | the lane's reschedule rule (`carrier.rs` `Reschedule::Preempt`) → `save_image` |
| Loaded → **HostBlocked** | a forwarded call blocks | `block_bound_forward`; resumed by `resume_retained_forward` |
| Loaded → **ZoneParked** | the vCPU idles with the loaded thread's record parked (`Held{None, Some(own)}` / `Requeued`) | the shared ARM settlement (3.1 item 4): `unhome`, `BlockedContinuation::from_zone_park`, the binding's `ZoneSave`. The seat is free |
| ZoneParked → **Runnable** | a sibling's wake, a timeout, a signal | EL1's wake publishes the record's handback (`el1_zone::hand_back`); the executor's probe takes it (`adopt_zone_handback` / `take_zone`) |
| Runnable → **Loaded** (from the zone) | the worker takes the row | `load_image` from `TaskCpuResidency::Zone` via `materialize_zone` |
| Loaded → **Exited** (raw `exit`, not last) | `exit` served in ring | EL1 `serve_exit` clears and wakes the tid word and retires the record; the lane sees the thread's terminal and retires its binding (`TaskBindingDirectory::retire`). The process and its other bindings are untouched |
| any → **Reaped** | a sibling's `exit_group` or a fatal signal | the neutral terminal owner (the Kernel's process exit): the caller's lane publishes the run's `GuestTerminal`; the pool's stop retires every other binding. A running sibling is on no vCPU (one seat), so there is no cross-seat kick to deliver in this slice |

A thread EL1 switches in natively on the slot (`Held{Some(current), _}`) is
taken off the vCPU by the same shared settlement and handed back
(`handback_current`), so that its own binding loads it: a seat only ever
services the exit of the task it holds.

### 3.3 Deletion target

- `ThreadExecutors::RootOnly` as soft A64's published value: the soft VMM
  declares its own `PROFILE` instead of inheriting
  `AARCH64_DEFAULT_PROFILE`.
- The two refusal witnesses and their helper:
  `soft_cpu_thread_clone_without_a_sibling_executor_is_a_counted_eagain`,
  `soft_cpu_raw_thread_clone_without_a_sibling_executor_is_a_counted_eagain`
  and `only_executor_refusals`
  (`carrick-softcpu-aarch64-host/tests/boot_probe.rs:2650`, `:2688`,
  `:2629`), each with a `[[retired]]` entry.
- `soft_carrier_boot_stamps_one_root_only_capability_record`
  (`tests/soft_seats.rs:2013`) is rewritten to assert the new value.
- `SoftZoneExit::IdleWithRootParked` becomes `Parked { own }`. The
  keep-it-loaded path of 2.3 (`SoftA64Seat::idle_parked`,
  `SoftZone::serve_idle_exit`) stays for the two staged cases of 3.1 item 4
  and goes when they are served by the zone wait.
- `build_sibling_builder` / `materialize_sibling` on the soft VMM
  (`facade.rs:4611`, `:4622`) stay refusing: nothing calls them on this
  path. They go with the legacy single-process loop (#3816's follow-up).
- The `RootOnly` variant and the ring refusal arm stay for
  `AARCH64_DEFAULT_PROFILE` (a backend that declares nothing) and the
  x86-wave2 lifecycle test; soft A64 was their last production publisher,
  so deleting the variant is a follow-up once no profile can produce it.

### 3.4 Order of work, each red-first on `carrick debug soft-run`

| # | Step | Witness |
|---|---|---|
| 0 | the four production witnesses (`a64_soft_run.rs`) | red on main: exits 91, 91, 91 and Go's 2 |
| 1 | `CarrierThreadBirths` + per-thread seat occupancy + shared futex table | hosted unit rows through `adopt_born_thread_at_first_entry`; negative: a foreign task's reservation and a stale generation are refused with the directory unchanged |
| 2 | the shared ARM zone-wait settlement on the soft seat; HVF calls the moved code | ping-pong; mutant: keep the parked task loaded → the ping-pong hangs to its bound |
| 3 | publish `Siblings`; delete the refusal witnesses | all four production witnesses green; mutant: `RootOnly` again → 91 |

Step 3 must not land before step 2 (section 2.3).

## Backends reached

| Backend | Reached | Why |
|---|---|---|
| Soft A64 | yes | the subject |
| HVF | compile and its own suite | it calls the moved zone-wait settlement and `for_born`; no behaviour change intended |
| KVM x86, soft x86 | no behaviour change | CPL0 births are native-owned and run in the leader's lease (1.1); `CarrierThreadBirths` is generic but has no CPL0 caller |
