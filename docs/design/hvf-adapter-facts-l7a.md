# HVF adapter facts for the cutover (#3956, #3948 L7a)

**Status:** the witnesses are written and compile for `aarch64-apple-darwin`.
The m4 results are **pending**: every "m4 result" cell below reads
`pending` until the signed run is recorded. A fact counts only once its
witness has run green on m4 with the run recorded here.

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
| 1a | A kick sent while the vCPU is outside the run is owed: the next run returns `CANCELED` at the host-set PC, with no guest instruction retired. | `hvf_fact_kick_outside_run_is_owed_to_the_next_run` | the next run executes the loop to its `hvc #1` (the kick was lost), or `x0`/PC moved before the exit | pending |
| 1b | The owed kick is consumed by that one return, and several kicks coalesce into it. | `hvf_fact_owed_kicks_coalesce_into_one_exit` (3 kicks); the run after the owed exit must reach `hvc #1` with `x0 == 2^20` | a second run also returns `CANCELED` | pending |
| 1c | The owner thread's own kick is owed the same way. | `hvf_fact_owner_thread_self_kick_is_owed` | as 1a | pending |
| 1d | A kick racing a guest exit is never lost: 2000 serialized kicks against a guest that exits on every `hvc` are each answered by exactly one `CANCELED`. | `hvf_fact_kicks_racing_guest_exits_are_never_lost` | any kick unanswered within 500 ms, or `CANCELED` count ≠ kicks + 1 | pending |
| 1e | A kick before the first entry is owed (already covered for #978). | `trap_engine_hvf_shutdown_kick_before_entry` (`just test-hvf-shutdown-kick`) | the pre-entry WFI never returns | pending (no recorded m4 run found) |
| 2a | A vCPU is bound to its creating thread: `get_reg`, `set_reg`, `run` and `destroy` from another thread are refused, and a refused write does not land. | `hvf_fact_vcpu_refuses_calls_from_a_foreign_thread` | any of the four returns `HV_SUCCESS`, or the owner reads the foreign write | pending |
| 2b | `hv_vcpus_exit` works from any thread, and a foreign kick is owed to the owner's next run. | same test | rc ≠ 0, or the owner's next run is not `CANCELED` | pending |
| 2c | `applevisor::vcpu::Vcpu` is `!Send`. | compile-time check in `hvf_adapter_facts.rs` | the crate stops compiling for `aarch64-apple-darwin` | holds (compiled) |
| 2d | The shared lane creates, runs and drops a seat's CPU on one worker thread. | `ProbeCpu` in `carrick-runtime/.../carrier/tests.rs` is thread-bound: every hardware call and its drop assert the creating thread, so every lane test that drives it, including the pool tests whose seat factory builds it, is a witness. Negative control: `probe_cpu_refuses_to_run_on_a_thread_that_did_not_create_it`. | a lane change moves the CPU (the assertion panics) | holds (Linux) |
| 3a | A VM's vCPU capacity is refused past its maximum, and returns as soon as the owner thread's `hv_vcpu_destroy` returns: a create right after it succeeds with no wait or retry. | `hvf_fact_vcpu_capacity_returns_when_its_owner_destroys_it` | no refusal at max + 1, or the create after the destroy is refused | pending |
| 3b | A guest `wfi` with nothing pending does not spin the host CPU, without and with the in-kernel GIC. The test records whether HVF traps the WFI (`EC 0x01`), parks inside the run until the kick, or completes it in the guest. | `hvf_fact_guest_wfi_does_not_spin_the_host_without_gic`, `..._with_gic` | thread CPU time over the run > 25% of its wall time | pending |

## Decision: vCPU affinity (§B.4)

**`Send` moves off `CarrierCpu` and `CarrierSeat`. It stays on
`CarrierSeatFactory` and on `CarrierCpu::Kick`.** This is v2's first option.
It rests on facts 2a to 2d.

- An HVF vCPU is thread-bound (2a), and applevisor already encodes that as
  `!Send` (2c). Keeping `Send` on the trait would force an HVF `CarrierCpu`
  to wrap the vCPU and check the owning thread at run time. That turns a
  guarantee the compiler gives for free into an `InvariantKind::Invalid` path
  that tests have to reach.
- The lane never needs to move a CPU. `executor_worker`
  (`carrick-runtime/src/vcpu_loop/executor.rs`) calls `factory.create` on the
  worker thread it spawned. `CarrierExecutorFactory::create` claims the seat
  inside that call (`executor/carrier.rs`, `self.seats.claim(..)`). The
  executor is dropped on that thread: `WorkerOutcome` returns only an
  `ExecutorId` (`executor/pool.rs`). `PersistentExecutor` itself is not `Send`
  (`executor/backend.rs`). Witness 2d makes this contract executable for the
  shared lane.
- The kick crosses threads by design, and HVF allows exactly that call (2b).
  So `Kick: Send + Sync` stays.

L7b makes the bound change when HVF implements `CarrierCpu`. Until then, KVM,
soft A64 and CPL0 CPUs remain `Send` and are unaffected. If 2a is red on m4
(HVF accepts foreign-thread calls), the decision still stands, because
applevisor's type is `!Send` regardless, but this note records the
divergence.

## Fact 1: the owed kick, and what it means for L7b

The `CarrierCpu` contract (`carrick-hal/src/carrier.rs`) asks that a kick
delivered after `arm_run_kick` returns "makes the next run return to the host
before any guest user instruction retires, or makes the current one exit".

- **If 1a to 1d hold,** HVF meets this natively. `arm_run_kick` needs no
  backend latch, and the kick is `hv_vcpus_exit` on the vCPU the slot names.
  The 1 ms re-kick in the signal pump (`vcpu_kick.rs`,
  `spawn_signal_pump_inner`) then compensates for no HVF loss. Its comment
  names the real cause: a `CANCELED` exit that lands inside Carrick's EL1 code
  consumes the kick, and `carrick-aarch64/src/owed_kick.rs` now owes that kick
  to the EL0 boundary. Whether the re-kick can go is then a census question
  (fact 4): does `pump:rekick-timeout` still fire, and with a host retry still
  owed?
- **If 1a is red** (lost), the lane's arm must carry an owed-kick latch for
  HVF, checked by the arm-and-recheck before entry (v2 §B.1, "kick between arm
  and probe"), and the re-kick stays until that latch exists.

## Fact 3: the capacity-release source

Two capacities matter, and each needs its own release source.

- **vCPU admission (`HV_NO_RESOURCES`).** Today
  `create_with_no_resources_backpressure` (`trap/vcpu_admission.rs`) parks on
  a condvar with a 25 ms timeout and retries for up to 10 s. A sibling
  vCPU's `vcpu_destroyed` (`trap.rs`) calls `vcpu_gate::notify()`, and the
  timeout covers a slot another process frees. If 3a holds, the owner-thread
  `hv_vcpu_destroy` return is a complete in-process release event. L7b's
  admission source is then a revision bumped in `vcpu_destroyed`, observed
  before the create probe and enrolled on after a refusal, with no timeout.
  Across Carrick processes, the shared permit table
  (`acquire_atomic_vcpu_permit`) is the release point. It has no OS
  notification today, so it needs one, such as a futex-style wait on the
  shared permit word. Capacity taken by a non-Carrick consumer has no release
  event at all. L7b must report that as a typed refusal, never poll for it.
  The E4 evidence (`docs/2026-07-08-hvf-residency-e4-evidence.md`) already
  records the machine-wide limit (127 VMs) and that a destroy and recreate
  loop works.
- **A waiting guest.** Under HVPatch, a guest wait parks the task in EL1, and
  an idle executor vCPU waits in EL1 (`owed_kick::run_idle_entry`). Fact 3b
  records what HVF does with that `wfi`. If HVF parks inside the run, the
  host thread holds no CPU while it waits. Its release events are then the
  kick (`CANCELED`), the GIC SGIs Carrick makes pending (`gic.rs`), and the
  vtimer. If HVF traps the WFI, the host executor must park itself, and the
  kick and SGI paths become its wake sources.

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

**Deletion rule for L7b.** An arm that stays at zero in every scenario is a
deletion candidate, with the census as its negative evidence. An arm that
fires needs a shared owner in the same L7b PR before its HVF code goes. The
deep HVF memory-owner code stays outside the program (v2 §E.4).

| Site arm | control | fork | vfork | exec | file first touch |
|---|---|---|---|---|---|
| (all) | pending | pending | pending | pending | pending |

## Commands for carrick-m4

At this PR's head, on carrick-m4. Never run Docker at the same time.

```sh
just test-hvf-adapter-facts 2>&1 | tee target/l7a/facts.log; echo "exit=${PIPESTATUS[0]}"
just test-hvf-shutdown-kick 2>&1 | tee target/l7a/shutdown-kick.log; echo "exit=${PIPESTATUS[0]}"
just build
for s in control fork vfork exec file; do
  case $s in
    control) cmd='/bin/true' ;;
    fork) cmd='for i in 1 2 3 4 5 6 7 8; do (x=$i; : $x); done' ;;
    vfork) cmd='' ;;
    exec) cmd='for i in 1 2 3 4 5 6 7 8; do /bin/true; done' ;;
    file) cmd='for i in 1 2 3 4; do /usr/bin/env true; done' ;;
  esac
  export CARRICK_RUN_ID="l7a-census-$s-$$"
  if [ "$s" = vfork ]; then
    set -- run ubuntu:24.04 /usr/bin/mawk 'BEGIN { for (i = 0; i < 8; i++) system("true") }'
  else
    set -- run ubuntu:24.04 /bin/sh -c "$cmd"
  fi
  timeout 600 target/release/carrick trace --script scripts/dtrace/hvf-adapter-site-census.d \
    --trace-out "target/l7a/census-$s.txt" -- "$@"
  echo "census $s exit=$?"
  scripts/sudo/kill.sh "$CARRICK_RUN_ID"
done
```

Return `target/l7a/facts.log`, `target/l7a/shutdown-kick.log` and every
`target/l7a/census-*.txt`, each with its exit status and the binary's
SHA-256 (from `just build`).
