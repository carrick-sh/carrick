Part of #3948. Closes #4307. Design: #4258 (L7b.4, §2.1 rules 1–2 and edges 1–6).

Seam: L7b.4

**Stacked on #4370, which must land first.** Without it, a stop or a child's exit doesn't end the root's waits. #4341, which this also needs, has landed.

## What was wrong, and what this changes

On soft A64 the host scheduled the run's root. Each time the root waited beside a live thread, the host parked it and later loaded it onto a new record, so the guest kernel lost the record it had registered (`leader_rehomes`; 19 of 20 entries on main).

Now the root stays on its registered record for the whole run, as it already does on x86 CPL0. Its waits, stops, signals, faults and exit have one owner, the ring.

HVF still passes `None` and keeps its host-scheduled root.

## Main changes

- **One load transaction.** `carrick-sched-core` owns the retained home: a load switches the registered record in, and a stopped seat rests it. The kernel's separate retain and refresh rules are deleted. A stop publishes through one of two entry points, for a resident thread or for a host-scheduled one, so a host-scheduled load carries no residency option.
- **One ARM seat policy**, in the ARM-shared `executor/carrier/aarch64/zone.rs`. Only soft calls it until HVF moves over (L7b.8). The seat asks what its queue head needs (`HeadDemand`): keep the seat, wait for a gate, drain in place, or refuse.
- **#4307's P1s.** A registered home is checked against the load's address space and serial. A load that meets the group's published terminal retires the lane instead of failing the run.
- **The root's exit is the ring's.** A raw `exit` beside live threads, and any thread's `exit_group`, retire the root in the ring through the same neutral owner as x86 (closes seam #3972 for the root). The lane stays loaded and keeps running the other threads until the process ends.
- **A terminal the host publishes first.** When the host retires the group before the ring has committed the root's exit, no ring thread is left to report the leader. The exit owner now takes the host's retirement receipt for that exact leader (`host_retired_leader`), so a close that waits for the group finishes. Before this, a host read beside a worker's `exit_group` hung.
- **Job control.** Admission still counted the root as loaded by the host, so a stop left the ring. `commit_ring_leader` clears that when the root becomes the ring's.
- **M4, ruling C.** A fault or entry on a registered home that no load switched in is refused.
- **A signal finds the root's wait in the ring.** With #4370 alone the host holds that wait for the root and ends it. The root now waits on the record it registered, so the ring ends it as it does any thread's.
- **A root loaded only to retire is not a refused home.** When the group's terminal is already published, the load answers `Terminal` and the lane retires the root. It has its own counter, `retained_home_terminals`. Every resident row requires zero of both, except the `exit_group` row, which requires exactly one such load.
- **Refused and counted:** a host birth beside a resident root (`resident_unmanaged_births`), a host thread at the head of its queue (`resident_head_refusals`), and a root with no ring thread stock, which goes back to main's behaviour (`retained_home_refusals`).

ISA witnesses: arm=a64_soft_run.rs::soft_run_root_resident_wait_keeps_its_registered_record; x86=x86_kvm_run.rs::mounted_static_x86_root_and_its_thread_sleep_in_ring

## Faults the ring now decides for the root (M4)

The host used to answer the root's faults. With a resident root the ring's fault policy answers them, and it was missing three answers. Threads born in the ring already hit the first two on main.

| Fault | Before this PR, in ring | Now |
|---|---|---|
| Access the mapping's protection denies, on a page the host backs | fatal, "broken fault supply" | `SEGV_ACCERR` (`Mapping::refuses`) |
| First touch of a page the host mapped from its own store (a private file page) | fatal, "broken fault supply" | the ring names the host (`FaultCause::HostOwned`), the host resolves it through its existing first-touch path, and the access reruns. Past the end of the file it is `SIGBUS` |
| A default-action `SIGSEGV` | exits 139, but the run's record had no fault | the ring leaves the fault in the thread's control slot, where the host's record reads it. The faulting PC and syndrome are now optional: the ring doesn't report them |

Only the root's address space may take the host route. Anywhere else it stays fatal.

## A separate defect the rows exposed

A duplicate of stdin (`dup(0)`) was left blocking, because it shares stdin's open file description. `read(0)` handles that by making stdin non-blocking first; reads through the duplicate didn't. An empty read then blocked the executor in the host's `read(2)`, and with soft's one seat no other guest thread could run. `read`, `readv` and `splice` on the duplicate now do what `read(0)` does. This is shared code, and main has the same defect.

## State machine (written before the fix)

One record `R`, the root's, on the slot `S` of the seat that loads it.

| State | `R.claim` | `S.current` | `S.host_record`, `R.home` | `S.retained_home` |
|---|---|---|---|---|
| Awaiting | no record yet | none | none | `AwaitingRegistration` |
| Seated | `OnCpu{S}` | `R` | `R`, `S` | `Record(R)` |
| ParkedInRing | `Parked` | another thread or none | `R`, `S` | `Record(R)` |
| Queued | `Queued{S}` | another thread or none | `R`, `S` | `Record(R)` |
| AtRest | `Free` | not `R` | none | `None` (no seat holds it) |
| Retired | freed, next incarnation | not `R` | none | `None` |

| Transition | Owner | What it does |
|---|---|---|
| load, never registered → Awaiting | slot publication (`carrier_loop.rs`) | sets the marker |
| Awaiting → Seated | the first EL1 entry that registers the root with ring stock (`AdmissionHome`) | the marker names `R`; `R` is switched in |
| Awaiting → not resident | `admit_entry_runtime`, no ring stock | withdraws the marker before `register_root`, counted; the root then runs as on main |
| AtRest → Seated | slot publication, `HomeRetention::Registered(R)` | checks terminal, incarnation, ownership, claim, `(tid, serial, mm)` and generation, renews the generation and switches `R` in. All or nothing: a refusal leaves the slot unpublished |
| AtRest, group terminal published → Retired | slot publication returns `Terminal`, the lane retires the thread | the root never re-enters the guest |
| Seated ↔ ParkedInRing ↔ Queued | the EL1 scheduler | unchanged |
| Seated, host exit → Seated | `settle_zone_exit` | the exit is the root's own; `R` stays switched in |
| Seated → AtRest | the seat's unload (`vacate_task_slot`) | the op blocks on a host source and the seat is released |
| any → Retired | the ring's terminal owner | release clears the marker |

`R` is `Seated` whenever the root runs at EL0. A fault as the first entry after a reload therefore selects `R` like any member's fault (M4, ruling C).

**The seat's run-queue head.** `ZoneTables::head_demand(S)` answers `Ring` (stay, wait in WFI), `Gate` (stay; the gate's release reschedules the slot), `Drain` (sweep and hand back in place, decide again; a drain that removes nothing is a counted refusal) or `Load` (a counted refusal).

## Existing mechanisms used

| Need | Existing mechanism |
|---|---|
| Keep the record across a load | L7b.1 `HomeRetention`, `RetainedHome`, `retain_home` (#4306) |
| Return to the idle entry with the root parked | `SoftZone::serve_idle_exit`, `service_idle_exit` |
| Drain cancelled and host-wanted records | `sweep_cancelled` + `hand_back_wanted`, moved from `probe_zone_runnable` to one function both call |
| Wake a seat waiting in ring | `WakeEffects` / `resched_slot`; the gate release adds slots to the effects it already delivers |
| Retire a thread a terminal reached | `settle_thread_exit` |
| Ring retirement of an entryless leader | `EntrylessRetirement::Ring`, as x86 CPL0 answers |
| Stop and continue the root | L7b.3b's job-control owner (#4315) |
| Supply a page the host mapped | `resolve_host_first_touch_with_owner_wait`, as for the ring's other root faults |
| Tell the host which fault ended a run | `publish_synchronous_fault` and `take_settled_native_fault_verdict` |

## Evidence

@@EVIDENCE@@

**Two rows failed in an earlier hosted run** ([50985198238](https://github.com/carrick-sh/carrick/actions/runs/50985198238), `01922a6858`). Both pass since:
- `…host_read_beside_a_workers_exit_group` counted a refused home. The root was only being loaded to retire, which now has its own counter.
- `…host_read_survives_stop_and_continue` hung. A stop didn't end the root's host read (#4350); #4370 fixes it.

## Differences from the design and the brief

- **The stop rows stop the root's child, not the root.** The run root is PID 1 of its namespace, and Linux drops `SIGSTOP` and `SIGKILL` that a member sends to PID 1 (pid_namespaces(7); #3321's ruling). A row in which a child stops the root would assert behaviour Linux doesn't have. Each stop row runs the same binary on the runner's own Linux first and compares. The root's own stop, which only an ancestor namespace can cause, is covered by the ring unit test `a_default_stop_parks_the_resident_root_on_its_own_record`.
- **`exit_group` from a running worker** never needs a host drain: the ring retires the parked root itself. The row asserts that (`loaded_root_exit`, no forwarded calls, no drains) instead of the planned `resident_head_drains > 0`. The drain arm keeps its unit tests and mutant.
- **After the leader's raw `exit`** the lane stays loaded. The design said it would retire; staying is simpler with one seat.

## Lines added and removed

Production lines, without tests, against #4333's head: the soft backend grows by 194 (`soft_a64.rs` +58, `runner.rs` +131, `persistent.rs` +5), the shared ARM seat policy by 53, and the other shared code by about 650, mostly the load transaction in `carrick-sched-core`. This layer removes the soft loop's parking of the root in a host zone wait, and the kernel's separate retain and refresh rules, but it adds more than it removes. HVF's own loop goes in L7b.8.

## Gates this PR touches

- **`soft_zone.rs`.** Every host entry of a resident root goes through the guest kernel's idle entry, so host work marked before an entry leaves there, before any guest instruction runs:
  - the two odd-window edge rows are reworked under the director's ruling, and the mutants they exist for, M3 and M4 of `4127-soft-a64-odd-window-edges.sh`, still die (Evidence). They open the window where a resident root really meets each check: after a call the host completes itself (`brk`), and at a chosen guest block before a futex wake;
  - the asynchronous odd-window row accepts that idle-entry exit as a third place to recover and still requires exactly one recovery;
  - the `clone`, `exit_group` and `rt_sigreturn` rows land the host work while the guest runs. `rt_sigreturn` expects no forwarded calls and each of its four calls served once. `exit_group` also requires one host re-entry after the mark;
  - the PID 1 row reads the address space from the root's record, because the slot's copy is cleared on a host visit, and checks the exit code before the wake count.
- **Residency rows (`a64_soft_run.rs`)** require zero refused homes and zero loads that only retire. The `exit_group` row requires exactly one of the second kind. Both used to be one counter.
- **`carrick_run_soft_a64_explicit_and_auto_selection…`** expected forwarded calls. It now expects none, and at least 2 guest entries.
- **`a64_observe_root_read.h`** (test fixture) duplicates onto fd 3 with `dup3`, so the fixture's descriptor numbers don't depend on what the runner left open.
- **Three IPC custody rows** (`a64_soft_run.rs`): a pipe or epoll wait beside a live thread no longer leaves the ring, so the rows now assert that it resumed there with no rehome and no host park. Two are renamed `..._resumes_in_ring`. `4118-ipc-wait-causes.sh` loses the mutant that broke the deleted custody path.
- **The threaded hashing row** asserted at least 4 forwarded sleeps. The root now sleeps in the ring, so it asserts 0.
- **Terminal receipts:** the SIGKILL row with a root in a pipe read now settles on the loaded lane and asserts the new `loaded_root_exit` receipt. The idle lane keeps its witnesses: they use a root blocked in a real host read.
- **`boot_probe.rs`, musl hello:** the exact list of calls served in ring gains `ppoll` (73, once). The run used to forward it.
- **`soft_dispatch_witness.rs`:** the fault receipts compare the same PC and syndrome, now wrapped in `Some`.
- **`arm_unregistered_host_cancel_commits_terminal_intent_before_record_release`** goes through the cancelled-record sweep first, as production does.
- **19 unit tests retired** with the kernel copies of the rules they tested (`.github/retired-tests/`). The replacements are in `carrick-sched-core` and `resident_root_tests.rs`.
- **Neutral debt: two admissions**, for three references. Two are false matches: the loop variable `nr` in a `dispatch/fs/tests.rs` test. An earlier head had renamed it to keep the count down; it is back, and recorded. The third is real and test-only: the odd-window rows raise a host `SIGTERM` that no kick announces, through `carrick_signal_linux`. The existing `carrick-kernel` ceiling drops from 2792 to 2563. The unused field `residency` is gone.
- **Registrations for new files:** `aarch64/zone.rs` in `executor-census-policy.json`, that file and `resident_root_tests.rs` in `surfaces.toml`, and the new rows in the `el1-thread-lifecycle` contract.
- **Mutant scripts:** `3988-terminal-owner.sh`, `4014-terminal-precondition.sh` and `4118-ipc-wait-causes.sh` follow the code they patch.
- No budget or known gap changes, and no ceiling rises except the two recorded admissions.

## Follow-ups

- An ARM fork child's leader still gets the host-thread answer for a raw `exit` beside its live threads, as on main.
- A `MAP_PRIVATE` file mapping made by a `vfork` child in the root's address space is still refused and counted.
- #4337: a process stopped in the ring shows `S`, not `T`, in `/proc/<pid>/stat`.

🤖 Generated with [Claude Code](https://claude.com/claude-code)


