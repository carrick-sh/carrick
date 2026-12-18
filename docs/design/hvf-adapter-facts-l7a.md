# HVF adapter facts for the cutover (#3956, #3948 L7a)

**Status:** all 8 raw-HVF facts hold on m4 (round 3, #4213
issuecomment-7829623501, run by the director at head `43aa29d876`, carrick
SHA-256 `c3804d27066b15579aefafb9edc56b04b03e1ce1163d2e9f71b1220b56f84353`:
`just test-hvf-adapter-facts` exit 0, every census trace exit 0 with
`complete=1|ended_by=guest-exit|errors=0`). One fact was false as first
written: a foreign thread *can* read and write a vCPU's registers, and only
run and destroy are refused. Round 2 (`ac1ee0d407`) showed that, and the fact
was restated (2a) and its witness rewritten to assert what HVF does. Round 1
(`ee0518f60e`) gave the first census and a green
`just test-hvf-shutdown-kick`. The independent review on #4213 tightened
the witnesses for 2a, 3a and 3b to assert the values round 3 observed; those
three ran green on m4 in round 4 (director, `27df6d0b54`, commands below). A fact counts only
once its witness has run green on m4 with the run recorded here.

Program #3948 moves every backend onto one neutral executor. Its layer L7b
puts Hypervisor.framework (HVF) behind the shared `CarrierCpu` lane and
deletes HVF-only orchestration. Design v2 (#3948, sections A and B) leaves
four HVF facts open, and L7b must not start until they are settled on
signed Apple silicon:

1. whether a kick sent while the vCPU is outside `hv_vcpu_run` is owed to the
   next run or lost;
2. the vCPU's thread affinity, and so the `Send` contract of the lane (§B.4);
3. which event returns execution capacity, both after `HV_NO_RESOURCES` and
   while a guest waits;
4. which HVF-only adapter sites a guest workload still reaches.

L7a changes no production behaviour. It adds tests, one USDT probe and one D
script.

## How each fact is witnessed

Each fact has a test that turns red if the fact is false. The raw-HVF tests
are in `crates/carrick-vmm-hvf/tests/hvf_adapter_facts.rs`. They drive a bare
VM with a few instructions of EL1 code, bypassing Carrick's kick, IRQ and
admission adapters. Each test runs in a fresh child process (one VM per
process) under a watchdog. A run that never returns is killed and reaped, and
the watchdog never sends a recovery kick, which would change the answer.
`HV_DENIED` is a failure, never a skip. Run them with
`just test-hvf-adapter-facts`. Each prints `HVF_FACT ...` lines with the raw
return codes, exit reasons, registers and timings.

| # | Fact | Witness | Red if | m4 result |
|---|---|---|---|---|
| 1a | A kick sent while the vCPU is outside the run is owed: the next run returns `CANCELED` at the host-set PC, with no guest instruction retired. | `hvf_fact_kick_outside_run_is_owed_to_the_next_run` | the next run executes the loop to its `hvc #1` (the kick was lost), or `x0`/PC moved before the exit | **holds**, m4 rounds 2 and 3: `CANCELED`, `pc=0x10004` (the host-set PC), `x0=0`, 333 ns / 875 ns |
| 1b | The owed kick is consumed by that one return, and several kicks coalesce into it. | `hvf_fact_owed_kicks_coalesce_into_one_exit` (3 kicks); the run after the owed exit must reach `hvc #1` with `x0 == 2^20` | a second run also returns `CANCELED` | **holds**, m4 rounds 2 and 3: 3 kicks → one `CANCELED` (375 ns / 750 ns), then `hvc #1` with `x0=1048576` after 267 µs / 239 µs |
| 1c | The owner thread's own kick is owed the same way. | `hvf_fact_owner_thread_self_kick_is_owed` | as 1a | **holds**, m4 rounds 2 and 3: `CANCELED`, `x0=0`, 208 ns / 250 ns; then the full loop |
| 1d | A kick racing a guest exit is never lost: 2000 serialized kicks against a guest that exits on every `hvc` are each answered by exactly one `CANCELED`. | `hvf_fact_kicks_racing_guest_exits_are_never_lost` | any kick unanswered within 500 ms, or `CANCELED` count ≠ kicks + 1 | **holds**, m4 rounds 2 and 3: issued 2000, lost 0, `CANCELED` 2001 both times; 3115 / 2966 HVC exits interleaved; worst kick-to-cancel 8.9 µs / 3.9 µs |
| 1e | A kick before the first entry is owed (already covered for #978). | `trap_engine_hvf_shutdown_kick_before_entry` (`just test-hvf-shutdown-kick`) | the pre-entry WFI never returns | **holds**: round 1, exit 0 (the run covers `before_entry` and `in_run`) |
| 2a | Run and destroy are bound to the creating thread: from another thread `hv_vcpu_run` and `hv_vcpu_destroy` return `HV_NO_DEVICE` (`0xfae94006`, "no VM or vCPU was available"). Register `get_reg`/`set_reg` are **not** refused off-thread. | `hvf_fact_vcpu_run_and_destroy_are_thread_bound_but_registers_are_not` (round 3; renamed from `hvf_fact_vcpu_refuses_calls_from_a_foreign_thread`) | a foreign run or destroy succeeds, HVF starts refusing register access, the foreign read does not return the owner's `0x5a5a`, or the owner does not see the foreign write's `x0 = 7` | **holds**, m4 round 4 (`27df6d0b54`), tightened witness green: `read_x0=0x5a5a owner_x0_after_foreign_set=0x7 run=0xfae94006 destroy=0xfae94006 vcpus_exit=0x0`. Round 3 (`43aa29d876`), restated witness green: `get_reg=0x0 read_x0=0x5a5a set_reg=0x0 owner_x0_after_foreign_set=0x7 run=0xfae94006 destroy=0xfae94006`. The foreign read saw the owner's value and the foreign write reached the owner. Round 2 (old witness, which asserted register refusal) failed with the same codes. |
| 2b | `hv_vcpus_exit` works from any thread, and a foreign kick is owed to the owner's next run. | same test | rc ≠ 0, or the owner's next run is not `CANCELED` | **holds**, m4 round 3 (`43aa29d876`): `vcpus_exit=0x0`; the owner's next run `CANCELED` at `pc=0x10000` with `x0=7` (the foreign write), 1.3 µs |
| 2c | `applevisor::vcpu::Vcpu` is `!Send`. | compile-time check in `hvf_adapter_facts.rs` | the crate stops compiling for `aarch64-apple-darwin` | holds (compiled) |
| 2d | The shared lane creates, runs and drops a seat's CPU on one worker thread. | `ProbeCpu` in `carrick-runtime/.../carrier/tests.rs` is thread-bound: every hardware call and its drop assert the creating thread. The pool tests, whose seat factory builds the CPU on the pool's worker thread, are the witnesses that the lane keeps it on that worker. The other carrier tests create and drive it on the test thread, so they only show the assertion does not misfire. Negative control: `probe_cpu_refuses_to_run_on_a_thread_that_did_not_create_it`. | a lane change moves the CPU (the assertion panics) | holds (Linux) |
| 3a | A VM's vCPU capacity is refused past its maximum, and returns as soon as the owner thread's `hv_vcpu_destroy` returns: a create right after it succeeds with no wait or retry. | `hvf_fact_vcpu_capacity_returns_when_its_owner_destroys_it` | fewer than `max_vcpu_count` vCPUs created, the refusal at max + 1 is not `HV_NO_RESOURCES`, or the create after the destroy is refused | **holds**, m4 rounds 2, 3 and 4 (round 4 at `27df6d0b54` with the tightened witness): `max_vcpu_count=64`, 64 created, the 65th refused `0xfae94005` (`HV_NO_RESOURCES`), the create right after one owner destroy `0x0` |
| 3b | A guest `wfi` with nothing pending does not spin the host CPU. With the in-kernel GIC (Carrick's default), HVF parks the vCPU inside `hv_vcpu_run` until it is kicked. Without the GIC, HVF traps the WFI to the host (`EC 0x01`). | `hvf_fact_guest_wfi_does_not_spin_the_host_{with,without}_gic` | with the GIC the run does not end `CANCELED` after at least half the 300 ms hold (`class != parks-until-kick`); without it the run does not end in a WFI trap (`class != traps-to-host`); or thread CPU over the run > 25% of its wall time (+5 ms) | **holds**, m4 rounds 2, 3 and 4: with GIC `parks-until-kick`, 310 ms wall (310.08 ms in round 4), 39 µs / 56 µs thread CPU, ended `CANCELED`; without GIC `traps-to-host` after 8.5 µs / 8.2 µs / 6.9 µs (`EXCEPTION`, EC 1, PC at the `wfi`). Round 4 (`27df6d0b54`) ran the tightened witness that asserts each class. |

## Decision: vCPU affinity (§B.4)

**`Send` moves off `CarrierCpu` and `CarrierSeat`. It stays on
`CarrierSeatFactory` and on `CarrierCpu::Kick`. No `Send` handle may expose
register access.** This is v2's first option, re-derived on the round-2
finding (facts 2a to 2d).

- **Run and destroy are thread-bound in HVF itself (2a).** Off-thread, both
  return `HV_NO_DEVICE`. Running a guest is a `CarrierCpu`'s core operation,
  so an HVF `CarrierCpu` cannot be `Send` without a run-time owner check on
  every entry. applevisor already encodes the binding as `!Send` (2c).
- **Register access is *not* refused off-thread (2a), and that is a hazard
  L7b must close by type.** HVF returned success for a foreign `get_reg` and
  `set_reg` on a stopped vCPU. Nothing in HVF orders such a call against the
  owner's `hv_vcpu_run`: a read can return a value the running vCPU is about
  to replace, and a write can land in the middle of the owner's
  save-and-restore sequence. Carrick's contract is that register state
  belongs to the stopped-vCPU owner (v2 §B.2: completion applies through the
  ISA leaf on the owner's CPU). So the type must not offer the off-thread
  path that HVF fails to refuse. With `CarrierCpu` `!Send` and every register
  method taking `&self`/`&mut self` on that CPU, no other thread can reach
  one. The only cross-thread handle is the kick (`VcpuKickDyn`), which
  exposes `kick()` and nothing else.
- **An existing raw-id path to retire in L7b.** `gic::reschedule_target(vcpu:
  u64)` reads `MPIDR_EL1` through a bare `hv_vcpu_t`, with "the owning worker
  calls this while the vCPU is stopped" as a comment only. HVF would not stop
  a foreign caller. L7b should route it through the owner's CPU type. This
  PR changes no production code.
- **The lane never needs to move a CPU (2d).** `executor_worker`
  (`carrick-runtime/src/vcpu_loop/executor.rs`) calls `factory.create` on the
  worker thread it spawned. `CarrierExecutorFactory::create` claims the seat
  inside that call (`executor/carrier.rs`). The executor is dropped on that
  thread: `WorkerOutcome` returns only an `ExecutorId` (`executor/pool.rs`).
  `PersistentExecutor` is not `Send` (`executor/backend.rs`). The
  thread-bound `ProbeCpu` makes this executable: the pool tests, which build
  the CPU on the pool's worker thread, fail if a CPU call or drop leaves that
  thread.
- **The kick crosses threads by design, and HVF allows it (2b).** So
  `Kick: Send + Sync` stays.

L7b makes the bound change when HVF implements `CarrierCpu`. KVM, soft A64
and CPL0 CPUs can stay `Send`; relaxing a bound breaks none of them.

## Fact 1: the owed kick, and what it means for L7b

The `CarrierCpu` contract (`carrick-hal/src/carrier.rs`) asks that a kick
delivered after `arm_run_kick` returns "makes the next run return to the host
before any guest user instruction retires, or makes the current one exit".

**1a to 1e hold, so HVF meets the contract natively.** A kick is latched by
HVF when the vCPU is outside the run. The next run returns `CANCELED` before
any guest instruction retires, and one return consumes it. Several kicks
coalesce, and no kick racing an exit is lost. So:

- an HVF `arm_run_kick` needs no backend latch: the kick is `hv_vcpus_exit`
  on the slot's vCPU, and HVF itself owes it to the next entry;
- because kicks coalesce, a kick carries no count. The reason for a kick (a
  reschedule, host work, a signal) must be published in Carrick state before
  `hv_vcpus_exit`, as `VcpuKickHandle::kick` already does with
  `mark_pending_host_kick`/`mark_pending_host_work`;
- the signal pump's 1 ms re-kick (`vcpu_kick.rs`) compensates for no HVF
  loss. Its own comment names the real cause: a `CANCELED` exit swallowed
  inside Carrick's EL1 code (setidthreadchurn's 45 s livelock), which
  `carrick-aarch64/src/owed_kick.rs` now owes to the EL0 boundary. The census
  (fact 4) shows it unreached in all seven scenarios, but none of them ran
  that livelock. It is a deletion candidate only, under the condition in
  fact 4.

## Fact 3: the capacity-release source

Two capacities matter, and each needs its own release source.

- **vCPU admission (`HV_NO_RESOURCES`).** Today
  `create_with_no_resources_backpressure` (`trap/vcpu_admission.rs`) parks on
  a condvar with a 25 ms timeout and retries for up to 10 s. A sibling
  vCPU's `vcpu_destroyed` (`trap.rs`) calls `vcpu_gate::notify()`, and the
  timeout covers a slot another process frees. **3a holds:** the owner
  thread's `hv_vcpu_destroy` return releases the slot synchronously (the very
  next create succeeds). So `vcpu_destroyed` is a complete in-process release
  event. L7b's admission source is a revision bumped there, observed before
  the create probe and enrolled on after an `HV_NO_RESOURCES` refusal, with no
  timeout.
  Across Carrick processes, the shared permit table
  (`acquire_atomic_vcpu_permit`) is the release point. It has no OS
  notification today, so it needs one, such as a futex-style wait on the
  shared permit word. Capacity taken by a non-Carrick consumer has no release
  event at all. L7b must report that as a typed refusal, never poll for it.
  The E4 evidence (`docs/2026-07-08-hvf-residency-e4-evidence.md`) already
  records the machine-wide limit (127 VMs) and that a destroy and recreate
  loop works.
- **A waiting guest.** Under HVPatch, a guest wait parks the task in EL1, and
  an idle executor vCPU waits in EL1 (`owed_kick::run_idle_entry`). **3b
  holds:** with the in-kernel GIC, Carrick's default, HVF parks the vCPU
  inside `hv_vcpu_run` (310 ms parked for 39–56 µs of thread CPU). So a
  waiting guest holds its executor's host thread but no host CPU. The
  witnessed event that ends the park and returns the seat to the host is
  `hv_vcpus_exit` (`CANCELED`). An interrupt delivered into the WFI (an SGI
  Carrick makes pending in `gic.rs`, or the vtimer) presumably ends it too,
  but that is **unwitnessed** here; L7b must witness it before relying on it.
  Without the GIC (the `CARRICK_HVF_GIC=0` hatch), HVF traps the WFI at once
  (`EC 0x01`), and the host executor would have to park itself. L7b should
  treat the hatch as unsupported on the shared lane or give it that park.

## Fact 4: the HVF-only site census

`hvf-adapter-site` (`HvfAdapterSiteEvent`, `carrick-observability`) fires on
every arm of the three sites #3956 names. Their line ranges have moved since
#3956 was written. On main at the base of this PR they are:

| Site | Current location | Arms |
|---|---|---|
| 1 host COW | `trap/cow_engine.rs`, `resolve_frame_cow_fault` (was 4755–4776) | pool refilled (EL1 retries) · host resolved · unresolved · not a write fault |
| 2 native backing supply | `metadata_grant/native_service.rs`, `supply_backing` (was 536–600) | root supply · refused · absent source (#3912) · file read · file empty · anonymous staged |
| 3 signal-pump re-kick | `vcpu_kick.rs`, the 1 ms timeout in `spawn_signal_pump_inner` (was 657–692) | timeout fired (arg2: host retry owed, arg3: kernel retry owed) |

`scripts/dtrace/hvf-adapter-site-census.d` counts the arms beside the guest
lifecycle phases and the kick probes. Run it once per scenario so each count
belongs to one workload:

| Scenario | Guest command (`ubuntu:24.04`) | What it exercises |
|---|---|---|
| control | `/bin/true` | no fork |
| fork | `/bin/sh -c 'for i in 1 2 3 4 5 6 7 8; do (x=$i; : $x); done'` | subshell fork without exec, COW on the shell's pages |
| vfork | `/usr/bin/mawk 'BEGIN { for (i = 0; i < 8; i++) system("true") }'` | glibc `system` is `posix_spawn` (`CLONE_VM|CLONE_VFORK`) |
| exec | `/bin/sh -c 'for i in 1 2 3 4 5 6 7 8; do /bin/true; done'` | fork plus exec |
| file first touch | `/bin/sh -c 'for i in 1 2 3 4; do /usr/bin/env true; done'` | dynamic loader maps and touches `libc.so` pages after each exec |
| signal (round 2) | a subshell sends 200 `SIGUSR1`s to its spinning parent | guest-to-guest signal delivery |
| itimer (round 3) | `/usr/bin/perl -e '$SIG{ALRM} = sub { $n++; alarm 1 if $n < 3 }; alarm 1; 1 while $n < 3; print "alarms=$n\n"'` | `alarm(2)` three times into a guest spinning at EL0 |

**Deletion rule for L7b.** An arm that stays at zero in every scenario is a
deletion candidate, with the census as its negative evidence, only if some
scenario could have reached it. An arm that only a fallback, an error or a
race reaches proves nothing by staying at zero: it goes only with a shared
owner for its function, or with the function. An arm that fires needs a
shared owner in the same L7b PR before its HVF code goes. Census counts are
probe hits per arm, not pages or bytes. The
deep HVF memory-owner code stays outside the program (v2 §E.4).

### Results (m4, rounds 1 to 3: `ee0518f60e`, `ac1ee0d407`, `43aa29d876`)

Round 3 is the labelled run: every trace ended by itself
(`HVFSITE1|summary|complete=1|ended_by=guest-exit|errors=0`) and printed each
line with its label. In rounds 1 and 2 the script never exited by itself, so
`carrick trace` cut it off 60 s after the traced child ended and printed the
aggregations unlabelled. Those rows were read by aggregation order, and
round 3's labelled counts confirm that reading. Each cell is
`round 1 / round 2 / round 3`. The `signal` scenario ran in round 2 only and
`itimer` in round 3 only. `@rekick` printed nothing in any round.

| Site arm (outcome) | control | fork | vfork | exec | file first touch | signal (r2) | itimer (r3) |
|---|---|---|---|---|---|---|---|
| host COW: pool refilled (1) | 0 / 0 / 0 | 5 / 5 / 5 | 5 / 5 / 5 | 5 / 5 / 5 | 4 / 4 / 4 | 2 | 0 |
| host COW: resolved, host frame COW (2) | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 | 0 |
| host COW: unresolved (3) | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 | 0 |
| host COW: not a write fault (4) | 68 / 68 / 68 | 97 / 97 / 97 | 146 / 146 / 146 | 96 / 96 / 96 | 96 / 96 / 96 | 99 | 166 |
| backing: root supply (10) | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 | 0 |
| backing: refused (11) | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 | 0 |
| backing: absent source (12) | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 | 0 |
| backing: file read (13) | 0 / 0 / 0 | 24 / 24 / 24 | 72 / 72 / 72 | 64 / 64 / 64 | 116 / 116 / 116 | 4 | 0 |
| backing: file empty (14) | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 | 0 |
| backing: anonymous staged (15) | 0 / 0 / 0 | 0 / 0 / 0 | 40 / 40 / 40 | 16 / 16 / 16 | 20 / 20 / 20 | 0 | 0 |
| pump: 1 ms re-kick timeout (20) | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 | 0 |
| context: `vcpu-kick` valid=1 rc=0 | 8 / 8 / 10 | 97 / 98 / 91 | 238 / 662 / 254 | 180 / 188 / 184 | 297 / 291 / 324 | 24 | 12 |
| context: `vcpu-canceled` at EL0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 1 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 1 | 0 |
| context: `vcpu-canceled` at EL1, surfaced / resumed | 0 / 7, 0 / 7, 1 / 6 | 4 / 87, 4 / 91, 5 / 83 | 2 / 226, 3 / 444, 5 / 238 | 2 / 174, 2 / 175, 3 / 176 | 2 / 291, 2 / 277, 4 / 309 | 1 / 19 | 1 / 7 |
| context: `kick-rearm-irq` where=1 (vector) | 0 / 0 / 0 | 1 / 1 / 1 | 0 / 1 / 1 | 1 / 1 / 1 | 1 / 1 / 1 | 1 | 0 |
| context: guest lifecycle root / process-exit | 1 / 1 each | 1 / 1 each | 1 / 1 each | 1 / 1 each | 1 / 1 each | 1 / 1 | 1 / 1 |

The site arms repeat exactly in all three rounds. Only the kick counts vary,
as timing would. The `signal` row produced 24 kicks and no re-kick:
guest-to-guest signals are delivered in ring through zone-slot kicks, not
through the host signal pump. The `itimer` guest printed `alarms=3`: three
SIGALRMs reached a guest spinning at EL0 over about 3 s, with 12 kicks and no
re-kick.

**What the census settles** (three runs per scenario, identical site counts):

- **The host frame COW is a fallback, not dead code.** `perform_frame_cow`
  resolved or refused nothing in any scenario (arms 2 and 3 are zero). But
  it runs only when `refill_guest_cow_pool` (`trap/guest_cow.rs`) returns
  false for a write fault: a carrier without a `GuestGrant` record, no COW
  grant pool, a descriptor owner that is not the guest, an MM not published
  for EL1, or a grant that cannot be provisioned (no frame, a full kernel
  reservation). No scenario forced any of those, so zero hits is not
  evidence for deletion. Arms 2 and 3 go only with a shared owner for
  `resolve_frame_cow_fault`, or with the function. Arm 4 (68–166 per run)
  is the fall-through that hands a non-COW fault to the runtime
  resident-fault plan. Arm 1 (4–5 per forking run) refills the EL1 COW pool
  so EL1 retries the write itself. Both fire and need a shared owner (the
  memory owner's typed adapter, v2 §L7b) before the function goes.
- **The native child backing supply is live.** File-read hits (24–116) and
  anonymous-staging hits (16–40; arm hits, not pages) run under every forking scenario, so
  `supply_backing` stays behind a typed memory-owner adapter in L7b. Its root
  supply, refusal, absent-source and empty-file arms were not reached. Those
  are error and race arms (#3912), so zero hits is not evidence of deletion.
  They go only with the function.
- **The signal pump's 1 ms re-kick is unreached in these scenarios, and a
  deletion candidate.** It never fired in any scenario in any round, while
  8–662 kicks per run were answered. Nearly all landed inside Carrick's EL1
  code and were resumed (`resumed=1`); `owed_kick` absorbs that case. The
  `itimer` row delivered three SIGALRMs to a guest spinning at EL0 with no
  re-kick. But the re-kick exists for setidthreadchurn's livelock
  (`vcpu_kick.rs`: a delivery kick swallowed at an EL1 boundary while a
  `__synccall` handshake starves), and no scenario here ran that. **L7b may
  delete it only with** a census run and a
  `CARRICK_PROBE_FILTER=setidthreadchurn` pass, both on a build with the
  re-kick removed, recorded on the deleting PR.
- **Caveat on attribution.** `hvpatch-guest-lifecycle` saw only the root and
  its exit, never a guest `fork` or `exec`, even under the fork and exec
  workloads. Native children evidently skip that probe. So each column is
  attributed by its workload alone, and the backing rows (which are
  child-only) are what show that children ran.

## Commands for carrick-m4 (round 4: the tightened witnesses, green at `27df6d0b54`)

Round 4 re-runs only the tests whose assertions the review tightened (3b's
class and park, 3a's count and refusal code, 2a's observed values). Each
`test-signed.sh` call holds the shared `carrick` lease itself.

```sh
mkdir -p target/l7a
for f in hvf_fact_guest_wfi_ hvf_fact_vcpu_capacity_ hvf_fact_vcpu_run_and_destroy_; do
  CARRICK_TEST_TARGET=hvf_adapter_facts perl -e 'alarm 900; exec @ARGV' \
    ./scripts/test-signed.sh carrick-vmm-hvf "$f" --ignored --nocapture \
    > "target/l7a/r4-$f.log" 2>&1
  echo "$f exit=$?"
done
```

## Commands for carrick-m4 (as run in round 3)

At this PR's head, on carrick-m4. Never run Docker at the same time. m4 has no
`timeout`, so `perl -e 'alarm N; exec @ARGV'` bounds each run.

```sh
mkdir -p target/l7a
just test-hvf-adapter-facts > target/l7a/facts.log 2>&1; echo "facts exit=$?"
just build
census() { # name, then the carrick run arguments
  s=$1; shift
  export CARRICK_RUN_ID="l7a-census-$s-$$"
  perl -e 'alarm 600; exec @ARGV' target/release/carrick trace \
    --script scripts/dtrace/hvf-adapter-site-census.d \
    --trace-out "target/l7a/census-$s.txt" -- "$@"
  echo "census $s exit=$?"
  scripts/sudo/kill.sh "$CARRICK_RUN_ID"
}
census control run ubuntu:24.04 /bin/true
census fork    run ubuntu:24.04 /bin/sh -c 'for i in 1 2 3 4 5 6 7 8; do (x=$i; : $x); done'
census vfork   run ubuntu:24.04 /usr/bin/mawk 'BEGIN { for (i = 0; i < 8; i++) system("true") }'
census exec    run ubuntu:24.04 /bin/sh -c 'for i in 1 2 3 4 5 6 7 8; do /bin/true; done'
census file    run ubuntu:24.04 /bin/sh -c 'for i in 1 2 3 4; do /usr/bin/env true; done'
census itimer  run ubuntu:24.04 /usr/bin/perl -e '$SIG{ALRM} = sub { $n++; alarm 1 if $n < 3 }; alarm 1; 1 while $n < 3; print "alarms=$n\n"'
```

The `itimer` row arms `alarm(2)` three times into a guest spinning at EL0,
the case the re-kick exists for if the timer's signal is host-published. Each `census-*.txt` ends with a labelled
`HVFSITE1|summary|complete=1|ended_by=guest-exit` line (`ended_by=tick-bound`
means the root-exit trigger did not fire; the counts are still labelled).
