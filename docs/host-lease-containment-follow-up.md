# Host lease supervision and containment follow-up

Leases cover one machine or VM, never its physical hypervisor (#639, owner
reversal of #565). Each worker VM, agent clone, KVM CI clone and oracle holds
only its own local flock. The standing controller holds no physical-host
lease across clone lifecycle operations. The SSH broker and its config were
deleted. Checkout admission precedes the local VM lease; nested commands
reuse that lease without upgrading shared admission.

On macOS the supervisor and an independent guardian share flock custody;
arbitrary commands, tests and guests own zero
flock descriptors. Caller exit and supervisor SIGTERM/SIGINT/SIGHUP request
cancellation. The supervisor cancels and observes supervised work exiting,
reaps its children, observes lifetime EOF, and only then releases exclusion on success. Cleanup failure releases with a
reported failed-run error under the bounded policy below. If the supervisor
fails cleanup, its guardian retains custody while recovering the workload.
The existing `try_exclusive` performs a zero-wait local flock attempt.

Linux uses a dedicated child subreaper. With child-list support, detached descendants remain owned even
after `setsid` and closing every inherited descriptor. Darwin selects members
by the workload session or the exact kernel scope-pipe identity. Cancellation
issues SIGKILL without first stopping processes. An EPERM helper keeps running
while exit observation and cleanup remain active within the single deadline.
Permission to signal is independent of permission to reap an adopted child.

## Explicit limits

- **macOS single-custodian SIGKILL:** supervisor and guardian share the locked
  description with last-close release authority. Guardian readiness and the
  supervisor's guardian-exit watch precede workload admission. A child-specific
  pre-exec handshake registers the workload session before user code can fork
  or close its scope writer. The guardian
  watches supervisor exit and the finish channel; the supervisor watches
  guardian exit. Either survivor cancels scope members and confirms their
  exit/reaping before dropping custody. Both single-holder SIGKILL cases are
  active deterministic regressions. Commands inherit no raw flock fd.
- **Loss of all custodians:** killing both macOS holders releases flock. Linux
  retains the sole-supervisor limitation. An ordinary runner is a proxy, not
  a custodian. No user-space watcher can survive its own SIGKILL.
- **Darwin detached close-all-fds descendants:** leaving the session and closing
  every inherited scope descriptor removes both membership proofs.
  `detached_closed_scope_descendant_is_cancelled` deliberately fails on Darwin
  when explicitly invoked with `--ignored`; it runs normally and passes on
  Linux. The fixture closes every duplicate, not just the advertised writer.
- **Darwin PID reuse:** every signal rechecks the kernel unique process ID and,
  when readable, `(pid, start seconds, start microseconds)` from
  `PROC_PIDTBSDINFO`. Root-owned helpers deny that full query; UID-independent
  unique-ID and short-BSD status queries preserve observation across UID changes.
  The native layout and permission rules are qualified against
  [Apple's process-info API](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/proc_info_private.h)
  and [implementation](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/proc_info.c).
  Exit watches register on the selected
  process and are authenticated again after registration. Reaping compares the
  same incarnation; it never waits on a replacement using `kill(pid, 0)`.
  Queries request zombie entries explicitly: NOTE_EXIT certifies exit, and
  `exited_child_is_not_reaped_until_waitpid` requires a child's identity to stay
  present until its parent's actual wait/reap.
  Deterministic model tests cover exit, reap and reuse before each signal check.
  There is still a window **after the final successful proc_pidinfo comparison
  and before PID-only kill acquires the kernel process reference**. A process
  exiting and its PID being reused in that window can cause a wrong signal.
  Start-time comparison is not atomic signaling or full crash containment.

These limits are part of the CLI/recipe help and the native contract. Single
macOS custodian failure is covered; arbitrary process trees and simultaneous
loss of all custodians are not. Ignored failures confer no acceptance.

## Bounded cleanup failure

Cleanup has one five-second deadline across cancellation, worker and descendant
reaping, and scope EOF. Interrupted native observations resume the same syscall under the unchanged
deadline, preserving exit authority across SIGCHLD. Permanent I/O errors return immediately; pending exit
and reaping observations must finish within that deadline. A typed
`HostLeaseError::Cleanup` reports the operation and cause, explicitly marks the
run failed. On macOS, supervisor failure leaves custody with the guardian
through its recovery cleanup; final custodian failure releases the lease. Failure is not acceptance or a promise that
unkillable work has stopped. The supervisor must not wedge the host indefinitely.
Linux subreaper `waitpid(-1)` through `ECHILD` is release authority; procfs child
lists only help cancel live adopted roots and are optional. Without those lists,
an undiscoverable live detached child may cause the bounded failed-run state.
The containment follow-up below remains necessary for stronger guarantees.

## Follow-up design

Before broadening the contract, establish kernel-backed membership independent
of file descriptors, sessions, argv and working directory. A periodic process
census cannot recover a descendant whose short-lived parent was already reaped.

For Linux, evaluate a delegated per-run cgroup v2 with atomic membership
assignment before exec, recursive `cgroup.kill`, and `cgroup.events` population
closure. Preserve subreaping for wait statuses and require empty membership
before release. Reject admission when delegation is unavailable.

For Darwin, qualify a kernel lineage/containment facility or an entitled
EndpointSecurity fork/exec/exit authority before implementation. Track process
incarnations from birth, fail closed on event gaps, and use an incarnation-aware
native signaling API. The SDK declares `proc_signal_with_audittoken`; integrating
it needs a maintained libc binding, qualified token acquisition, platform
availability checks, and native red-first tests. A start-time check followed by
kill cannot replace that atomic operation.

The macOS implementation now uses cooperating supervisor/guardian custody.
For stronger containment and other hosts, extend this explicit fault model:
at least one dedicated holder survives any single supervised process failure.
Guardians must receive durable membership and exit evidence before admission,
retain exclusion while recovering a dead worker/supervisor, and never pass
flock into the workload. Test SIGKILL of each actual holder independently, loss
of cleanup privilege, descriptor closure, reparenting and PID reuse. If all
holders die, kernel flock cannot remain held: stronger recovery needs durable
admission state checked by every participant, including Docker, before work.
Privileged containment/service installation is a separate reviewed change.

## Disk admission and build leases (#1693)

All participants on a gate Mac use the same host lease, including the
installed `/usr/local/bin/carrick-xtask` supervisor used before a checkout
can build its own xtask. Install a protocol-compatible supervisor before
running these workflows; do not bootstrap it beside a gate.

`just check-disk` takes exclusive `gate` admission before reading free space.
A shared build therefore drains before the floor is evaluated; there is no
disk retry loop. A shortage after admission is real and reports both free
GiB and floor GiB. `just build` checks the floor first, releases standalone
exclusive admission, then takes shared `carrick` admission through its build
and signing. Under an existing gate both admissions reuse the exclusive
lease. Never call `just build` under an outer shared lease: check admission
before taking shared custody instead. Shared-to-exclusive upgrades are
refused, not waited on.

The HVF workflow uses the installed supervisor for pre-checkout disk
admission and for building checkout xtask. Its checkout tool lives in
`target/lease-tools`, outside the host-gate debug-tree prune. PR jobs'
`ci-prebuild-xtask` similarly uses the installed supervisor on gate Macs.
Shared builds do not wait for gate-owned resources: their checkout admission
is shared, Cargo locks belong to their own checkout, and they never acquire
a remote checkout lock. Remote acceptance still takes its checkout lock
before host admission.

Direct `scripts/build-signed.sh` and `scripts/test-signed.sh` invocations
still bootstrap xtask before their internal admission. Until those entry
points are changed, invoke them through the installed supervisor in shared
`carrick` mode. This remaining gap is recorded on #1693; these changes alone
do not establish complete host coverage.

## Signed accept holds gate only for guest execution (#2013)

`accept --phase signed` (and the signed half of `--phase all`) is the one
entry point split so far. It admits disk with `just check-disk` under
`gate`, then runs its build and execution as two complete supervised runs
through `carrick-xtask signed-phases`: the build phase (the host phase of
`--phase all`, fixture verification, `just _build`, release signing) under
shared `carrick`, and, once that supervisor and its cleanup have finished,
the execution phase under `gate` on the ordinary `HOST_LEASE_WAIT_LIMIT`
wait. There is no upgrade and no nesting.

The build phase lists everything the guests will run that exists before
the lease is released: the signed release binary (SHA-256, CDHash and
LC_UUID on macOS) and every installed fixture, including
`target/fixtures/installed.json`, the bundle's probe and guest fixtures
and candidate-built probes (SHA-256 content hash, since a Linux ELF carries
no code signature). After gate admission the identities are compared, and
the fixtures are verified against their manifest again, before the first
guest step. A change refuses execution; the receipt records both leases and
the identities as `signed_admission`. The test executables, the carrier
copies and the `conformance-probes` build that `scripts/test-signed.sh`
produces are built inside the execution phase, under gate, so they never
cross a released lease.

Under an outer `gate` both phases reuse it and nothing splits (test-signed
inside accept reuses the same gate through its own `host-lease --mode
carrick`). Under an outer `carrick` lease signed accept is refused before
disk admission or any build, because shared admission never becomes
`gate`. Host-only accept phases are compilation and host tests under
`carrick`, except the `kvm` and `el1-native` profiles, whose host steps
boot guests and keep `gate`.

`scripts/test-signed.sh`, the `signed-gate execute` pair and the
`conformance-probes` CLI suites keep their existing leases. Each is a
separate #2013 follow-up, landing with its own complete artifact admission
(guest fixtures, the parity CLI) and witnesses, with an inherited gate
preserved in the executor.

## Machine quietness and lease modes

Moved from `AGENTS.md` (#2118).

- **Machine quietness:** signed `just accept` holds exclusive `gate` only for
  guest execution and builds under shared `carrick` (see the #2013 section
  above); `scripts/test-signed.sh` holds shared `carrick` mode through build,
  signing, execution and scoped cleanup (its split is a #2013 follow-up). Host
  tests/compilation compete for CPU and memory too. Both refuse `yes`, `stress`
  and `stress-ng`, reporting PIDs and parent commands. Deliberate load requires
  `CARRICK_ALLOW_LOAD=1`; logs record detected load and acceptance receipts
  include it. Contention fails explicitly after `HOST_LEASE_WAIT_LIMIT` (one
  hour), never skips. `CARRICK_HOST_LEASE_PATH` changes the lock file for tests;
  every participant on a gate host must use the same path. Never unlink a live
  lock file. Quietness is for **performance measurement**, where load changes
  the measured number; a **correctness** verdict (signed EL1 suites, smoke,
  conformance) must hold under host load (owner, 2026-11-01, #231). Never wait
  for a quiet box or re-run before one: a verdict that changes with load is a
  kernel defect, filed `flaky`.

## Rules for agents

Moved from `AGENTS.md` (2026-12-10), which keeps the short form.

- Signed `just accept` builds under shared `carrick` and holds exclusive
  `gate` only while guests run, re-verifying the binary and fixtures after
  admission (#2013). Guest-booting host profiles (`kvm`, `el1-native`) keep
  `gate`. `scripts/test-signed.sh` holds shared `carrick`.
- Deliberate load needs `CARRICK_ALLOW_LOAD=1` and cleans up after itself.
  Every `dtrace -Z` session is bounded.
- Lock order: remote checkout lock, then host lease, then work. Never upgrade
  a shared lease (release `carrick` fully, then request `gate`), and never
  unlink a live lock file.
- Proxmox worker VMs take their in-VM lease, never the physical host (#639).
- Admitted checkouts key on device and inode: remove and re-add, never copy.
  See also [`ci/mac-hvf-runner.md`](ci/mac-hvf-runner.md).
