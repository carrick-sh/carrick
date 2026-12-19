# x86 exec family (#2235, #2142)

Contract: `process.exec.custody`. Linux authority: execve(2) and execveat(2).
Successful replacement must enter the new image without returning; a pre-arm
failure preserves the old image and returns the specific errno. The successor
and its still-live parent must keep independent MMs and inherited descriptors.
No retries, widened budgets or host-side descriptor/stack editor are permitted.

## Existing mechanisms

ARM's exec owners come first. The run root execs through the host:
`HvpatchExecVenue` implements the shared `RootExecVenue`
(`crates/carrick-runtime/src/vcpu_loop/exec.rs:1800`), driven by
`drive_root_exec` (`crates/carrick-kernel/src/kernel/exec_transaction.rs:244`).
A native fork child execs through the neutral ring owner:
`begin_exec_service` (`crates/carrick-el1-linux/src/native_process_runtime/service.rs:1188`)
proposes the successor, `complete_exec_prepared` (`:2872`) adopts it and
`commit_exec_successor` (`:2503`) rebinds the record. The closed successor
slot, adoption and cancellation are `crates/carrick-el1-linux/src/exec_successor.rs:152,241,287`.
ARM's carrier answers the request in `NativeService::prepare_exec`
(`crates/carrick-vmm-hvf/src/metadata_grant/native_service.rs:334`) and the
crossings in `service_native_exec_{adopt,cancel,settle}`
(`crates/carrick-vmm-hvf/src/metadata_grant.rs:2064,2194,2235`). The shared
fork stock moves a child to its successor and settles the predecessor
(`crates/carrick-hal/src/fork_stock.rs` `replace_child_for_exec`,
`settle_exec_predecessor`).

x86 reuses all of these. Before this change it had the loader
(`prepare_native_x86_exec_image`, `crates/carrick-runtime/src/runtime/exec.rs:146`),
the stager (`stage_x86_exec`, `crates/carrick-x86-cpl0-host/src/cpl0_exec.rs`),
the adopter (`X86ExecSuccessor`, `crates/carrick-x86-cpl0/src/exec_successor.rs`)
and boot's editor as a successor build (`build_x86_successor`,
`crates/carrick-x86-carrier/src/initial_boot.rs:391`). The exact-MM alias it
now reads and writes through is the COW copy window
(`crates/carrick-mmu-core/src/x86/copy_window.rs`), which boot already
provisions in every root.

Root rebinding for the KVM executor is on main: `RootBinding::replace_exec`
and `CarrierExecutor::retarget_loaded_task` (`crates/carrick-runtime/src/vcpu_loop/executor/carrier.rs`),
`ProductionCpuLease::retarget_root_exec`
(`crates/carrick-x86-cpl0-host/src/cpl0_boot.rs:1451`), the venue-typed
`PendingExecReplacement::cpl0` (`crates/carrick-runtime/src/vcpu_loop/executor/binding.rs:400`)
and `Cpl0TaskBindingDirectory::replace_exec` (`cpl0.rs:1901`). No x86
`RootExecVenue` publishes it yet.

## The fork-child path (#2235, implemented)

1. Ring entry: a claimed fork child's execve/execveat stages its payload
   (`native_exec_stage_request`) and begins the shared service through
   `begin_exec_call` (`service.rs:1245`), the inline-settling twin of the
   host-file call (`native_exec_call`,
   `crates/carrick-x86-cpl0/src/linux_personality.rs:745`). A staging fault
   is supplied through the owner fault path and the syscall re-entered; a
   refused supply is EFAULT. The ring census records the call as served once
   the owner takes it. A root's exec keeps the counted ENOSYS
   (`settle_unwired_native_service`, which no longer stages anything).
2. Host Exec arm: `service_native_notice` authenticates the payload and the
   ring's proposed manifest and hands them, with custody released, to the
   runtime's loader (`load_native_x86_exec`). `finish_native_exec`
   (`cpl0_exec.rs:1038`) returns a loader errno as the exec's errno, or
   stages the successor and one build extent, seals the manifest with a
   fresh receipt and the extent (`ExecSuccessorManifest::seal_with_build`)
   and publishes it on the exact ticket. A ring that cancelled meanwhile gets
   no manifest and the preparation is released. A stock refusal parks the
   request with its ticket outstanding; every crossing that can return
   tables probes woken parked requests once (`probe_parked_execs`).
3. Build extent: one wire layout, `crates/carrick-el1/src/isa/x86/exec_build.rs`,
   owned by neither side. The host encodes a header (boot's request record
   with its own magic), the rows, strings, grants (tables first, the first
   being the sealed root), a publication area and the initialized file
   bytes, each region's on its own pages at its user page offset.
4. Guest build: before the consuming crossing, `X86PrepareCross` runs
   `ServiceExecBuild` (`crates/carrick-x86-cpl0/src/native_process.rs:272`):
   `build_exec_successor` (`crates/carrick-x86-carrier/src/exec_build.rs:119`)
   reads the extent and writes the unpublished frames one page at a time
   through the predecessor's copy window (`with_copy_window_frames`), runs
   boot's editor, checks the sealed root and stack pointer, and writes its
   publications and results back. The host never writes a descriptor or the
   stack.
5. Crossings on `NATIVE_EXEC_PORT` (RDI names the operation, RAX the stack
   record). Adopt (`adopt_prepared`, `cpl0_exec.rs:1301`) authenticates the
   receipt, its sealed identity against the stopped predecessor, the
   manifest and the build's results (`read_exec_build_results`: every byte
   the host wrote unchanged), binds the closed space's root, replays every
   publication into the carrier's descriptor model and commits the data
   frames as boot does, releases the extent, and moves fork-stock custody
   keeping the linked tables as the successor's
   (`replace_child_for_exec_with_tables`). Cancel zeroes and returns the
   reservation; the ring's slot retires the root. Settle runs from the
   maintenance root (the carrier admits only this port and the work port
   there): it moves the task's registered CR3 to the successor and releases
   the predecessor like a reclaimed child, or defers that release to the
   next quarantine drain.
6. Resume: after the owner commits, the scheduler enters the record's new
   context on the successor's root (`native_execution.rs`).

## Witnesses

The fork-child exec successor's x86 initial FP state is FCW `0x037f` and
MXCSR `0x1f80`. The native Linux x86-64 oracle, built from
`native_exec_marker.S` with `cc -nostdlib -static -no-pie`, passes `fnstcw`,
`stmxcsr`, and an inexact `1.0/3.0` SSE `divsd`, prints `X`, and exits 0.
The production KVM `native_fork_child_execs_static_successor` binding runs
that same successor after fork and exec. The control-word checks precede the
inexact division so an unmasked FP exception cannot be mistaken for success.

The static-child and three root cases reuse closed drafts #2149 and #2146.
The child retains its original 32-exit budget; the root cases retain 128.
The new `native_fork_child_execs_while_parent_keeps_running` blocks SIGUSR1
and SIGUSR2 before fork. After replacement, the successor signals SIGUSR1 to
its parent and consumes the parent's SIGUSR2 acknowledgement with
rt_sigtimedwait. The parent receives the successor's signal, acknowledges it,
and only then collects wait4 status and prints `live-exec-ok`. Both signal
waits have a five-second bound; a returned child errno is propagated by the
parent. The syscall census requires that the fixture actually reached exec. The
successor checks initial stack alignment, argc, argv and the empty environment,
then writes and reads its stack before announcing replacement. The parent
checks that its own stack canary survived before sending the acknowledgement.

This uses signal-owner operations rather than in-zone pipes: the separate
`in_zone_child_pipe_write_without_ipc_execution_is_counted_enosys_in_ring`
production witness explicitly pins the missing IPC execution binding. The
initial pipe handshake was red before exec and is superseded by this signal
exchange; that original log remains evidence, not exec proof.
A native x86 fixture sanity run checks the assembly; it is not the required
native-arm64 Docker semantic/timing oracle.

Every caller gets an explicit host filesystem backend so the temporary ELF
can actually resolve once exec transport is wired. The production CPL0 image
and scheduler pool remain the entry point; no test helper performs replacement.

The two child witnesses and
`native_fork_child_exec_refusals_return_their_errno_to_the_old_image`
(ENOENT and ENOEXEC from the child's old image) are green with the child
server. The root witnesses are green with the root's server (#2142, below).
The root's exec takes the native exec service, not a host crossing, so the
crossing allowlist does not change.

## Parked exec and signals (#2273)

Linux `execve(2)` and `signal(7)` govern the signal boundary: a pending caught
SIGUSR1 outlives the parked service, then the successor's reset-to-default
disposition terminates it; SIG_IGN persists through exec and the successor
exits normally. A default-terminate SIGTERM ends the child and reaps the
outstanding ticket without waiting for its fork-stock holder. The native Linux
oracle recorded SIGUSR1, normal exit 7, and SIGTERM respectively with a
pending signal across exec. The x86 KVM production witness keeps a second live
child holding stock and observes an actual successor-table refusal in every
case. It also retains the SIGKILL control.

The red KVM witness (`2273-round4-red4`) showed caught SIGUSR1 returning the
saved syscall number RAX=59 to the old image (its negated exit was 197);
SIGTERM waited until the holder's five-second bound ended. The fixed KVM
witness (`2273-round4-fix2`) passed all six focused child-exec cases. The
shared service excludes exec from ordinary signal interruption
and lets only a deliverable default-terminate signal cancel it. Fatal signal
work drives a host probe of the parked ticket. An error while probing preserves
all unprocessed parked execs.

The final cancellation boundary adds two production KVM witnesses under the
same stock pressure. `native_fork_child_exec_fatal_signal_beats_caught_signal_while_parked`
queues caught SIGUSR1 before default-fatal SIGTERM and records any old-image
handler write. On `c61e80c77`, the handler wrote `H\n` before the child died:
`2273-red-a` failed with stdout `[72, 10]`. The real two-thread fork child in
`native_fork_child_exec_sibling_fatal_signal_retires_parked_caller` has a
sibling consume SIGTERM while the exec service is cancelled; it records `R\n`
if the old image resumes. On the same head, `2273-red-b8` exited 197, the
negation of saved syscall number 59, rather than being reaped as signaled.

The native Linux oracle (`native_exec_signal_oracle.c`) installs a seccomp
user-notification listener that holds the real `execve` syscall in the kernel.
With caught SIGUSR1 then default-fatal SIGTERM, Linux reports a SIGTERM wait
status and zero old-image bytes. With a real sibling receiving SIGTERM while
the caller's `execve` is held, Linux again reports SIGTERM and zero old-image
bytes. The KVM sibling reduction uses `rt_sigtimedwait` to consume the first
SIGTERM after cancellation was selected, exposing the otherwise unreachable
`NoPending` handback. Its pre-fix exit 197 proves the signal had been removed
before the old image resumed. The green check requires no old-image marker and
the Linux SIGTERM wait status; the sibling's `S\n` marker proves it ran before
the parked exec. One fatal-signal choice is retained through the service ACK;
completion uses the existing group-exit path, with no extra wait or poll.
The focused KVM run `2273-green-final` passed all eight child-exec rows with
the native oracle enabled. The Linux oracle reported
`signaled=1 signal=15 old_image_bytes=0` for both the one-thread and two-thread
seccomp-held `execve` cases. The sender and target were pinned to one allowed
CPU so the two signal publications occurred before the target ran.

## Stack adoption

The staged successor imports a PRIVATE|GROWSDOWN stack before admission,
where boot inserts it after admission. The neutral slot's `prepare_adoption`
(`crates/carrick-el1-linux/src/exec_successor.rs:92`) calls `finish_import`.
That seals admission and notification sources; it does not add ANONYMOUS to
imported rows (`crates/carrick-core/src/mm/reservation/root.rs`). Boot's
`insert_opaque` also strips ANONYMOUS. Thus both describe a carrier-built
opaque stack, not a demand-zero anonymous stack. The VM-free characterization
`exec_import_and_boot_insertion_preserve_the_same_opaque_stack` drives the
production slot admission and adopter in both orders, checks the entry stack
row remains opaque with identical range/protection/flags, then drops the
rollback token and checks the space was retired. The live-parent witness's
successor now writes and reads its initial stack on the production carrier.

## Overlap

#2084 owns native executable-link identity and changes shared exec services,
HAL backing custody and the runtime loader. Reuse its live executable object
and per-MM backing custody for #1903; do not create a path snapshot or another
identity registry. #2263 owns x86 fault contention and changes shared native
service continuations. #2266 owns prepared-page publication for fork faults.
No production function from those diffs is changed by the witness commit.

Signed ARM execution, native-arm64 Docker comparison, the x86 scoreboard A/B,
and the full final-head gates remain required before accepting the exec fix.

## Root exec (#2142)

The x86 run root is a ring-native process whose filesystem authority,
credentials and `/proc/self/exe` identity the host Kernel retains
(`host_root_retains_filesystem`). Its descriptors live in the ring's
namespace for its host table (`serve_host_root_file`: "descriptor allocation
belongs exclusively to the ring namespace"). Its exec takes the child's ring
path, and the host Kernel's half runs at the root's settlement:

- **Claim.** `native_exec_claimed(RootExecServer::NativeService, ..)` claims
  the root's `execve`/`execveat` on x86. AArch64 passes `HostForward`: its
  root still forwards to the host's `drive_root_exec`.
- **Request.** The root's request crosses unsealed. The carrier's loader
  resolves it under the root's own capability (`NativeExecAuthority::HostRoot`,
  chosen by the ticket's authenticated origin). ENOENT, ENOEXEC and E2BIG
  return to the old image before the seal.
- **Adopt.** The fork stock takes the boot-built predecessor through its root
  form (`ExecPredecessorForm::Root`). A predecessor an earlier root exec
  moved into the stock leaves like a child's. The loader's
  `ExecImageIdentity` rides the exec owner's row as its attachment.
- **Ring commit.** The ring closes the root's close-on-exec descriptors in
  its namespace in place (`exec_deferred`), as it does a fork child's.
- **Settle.** The root's `ExecSettlement::Root` becomes a `RootExecSettled`.
  The CPU refuses guest entry until the executor has consumed it.
- **Kernel half.** The executor runs the shared `drive_root_exec` with an x86
  `RootExecVenue` (`carrick-runtime` `executor/cpl0/root_exec.rs`):
  - it prepares on the ring-issued MM (`Kernel::adopt_authenticated_exec_mm`);
  - it hands the root's descriptor namespace to the successor's staged table
    (`FileTable::hand_ipc_to_exec_successor`), so the ring keeps it;
  - it commits;
  - it publishes `PendingExecReplacement::cpl0`. The successor binding
    carries the ring thread's execution generation, which exec advances.

  The worker then retargets the root before the CPU's next entry. A failure
  here kills the run with SIGSEGV (past no return).
- **Owed work.** A native service is never declined for owed host work on
  x86. That transport has no replay, and the exec would be refused ENOSYS.
- **Custody.** The carrier consumes the settlement only on the lane holding
  the root's loaded custody; on any other lane the exec owner hands it back
  (`ExecSettlement::NotHere`) after the ring's point of no return. So the
  ring claims a root exec only for that lane's host-loaded home record
  (`RootExecServer::native_service_for`). The leader is that record from
  boot, and a home record runs on its home lane only, whatever its
  affinity: its exec always settles on the custody lane. A non-leader root
  thread holds no custody on either CPU, and its exec stays unrouted (the
  counted ENOSYS main gives) before anything is staged.

Witnesses: `production_root_exec_{replaces_image_and_runs_static_successor,
of_a_missing_path_is_enoent,of_a_non_elf_file_is_enoexec,twice_runs_the_second_successor,
with_a_running_sibling_thread_runs_the_successor,closes_only_close_on_exec_descriptors}`
on the loaded lane. The image, twice, running-sibling and fork-wait4-exec
(`production_root_fork_wait_exec_*`) witnesses also run with the root's
affinity on the idle peer and on either CPU, and assert every settlement
lands on the custody lane (exec owner census `handed_back` 0).
`production_root_thread_exec_*` witness the non-leader thread's unrouted
exec on all three affinities (red on 0ab17c717 with a ring fatal: the exec
drain killed the yielding leader). The fixtures with a native run also run
as the Linux oracle.

What remains (follow-ups):
- A non-leader root thread's exec is unrouted (#2723): Linux runs the
  successor with the thread taking the leader's TID, which needs the root's
  custody to move with it.
- The boot-built predecessor's frames and tables are not returned on root
  exec. The root form has no stock custody for them.
- The host's own `FileTable` for the root mirrors only what the host
  installed. The ring's namespace stays authoritative, as before exec.

## Soft A64 run root (#4225)

Soft A64's run root execs through the same ring owner and the same Kernel
half. The carrier's typed root exec row (`RootExec`, nibble 13 of the
capability word) says who serves it: the soft carrier advertises
`RootExec::Ring` with `ExecVenue::NativeSuccessor`, so EL1 routes the
leader's execve to the native exec service
(`RootExecServer::for_arm_capabilities`). `AARCH64_DEFAULT_PROFILE`, HVF and
KVM aarch64 advertise `RootExec::HostForward` and keep their host path. A
non-leader root thread's exec stays unrouted (`NoCustody`), as on x86: a
counted ENOSYS in ring.

- **Route.** The root's own entry is its host-loaded venue, never a
  native-owned one, so the owned ARM exit (`arm_native_exit`) takes an exec
  on a ring venue from any entry. An unclaimed exec there never keeps the
  host route (`unclaimed_native_exec`): the carrier serves no root exec
  from the host, so the forward would end the run.

- **Load.** The shared loader (`prepare_native_guest_exec`) resolves the
  root's image under its retained filesystem authority
  (`NativeExecAuthority::HostRoot`), the host-file venue a soft child's
  exec uses. The root's Kernel half (`RingRootExecLoad`) rides the exec
  owner's row as its attachment.
- **Settle.** The soft fork stock splits the `Root` settlement
  (`arm_settle_exec`), releases the predecessor and keeps the root custody,
  the authenticated successor MM and the load. It marks slot 0's host kick,
  so EL1 bounces to the host before the successor's first EL0 instruction.
- **Kernel half.** The loaded lane takes the settlement at that stop and
  runs the shared `serve_ring_root_exec`
  (`carrick-runtime` `executor/root_exec.rs`), the venue x86 now shares. It
  publishes `PendingExecReplacement::soft_a64`. The worker retargets the
  seat (`retarget_loaded_exec`: the carrier's root, context, zone MM and
  slot publication) before the CPU enters the guest again. A failure past
  no return kills the run with SIGSEGV.

Witnesses (Linux/aarch64, `a64_soft_run.rs`):
`soft_run_root_exec_{from_two_threads_tears_down_the_sibling,failure_before_commit_keeps_the_predecessor,releases_the_predecessor_after_commit,from_a_non_leader_thread_is_a_counted_enosys}`.
VM-free (any host): `arm_root_exec_on_a_ring_venue_never_keeps_the_host_route`.
Mutants: `scripts/mutants/4225-root-exec-retarget.sh`.

#1903: a native child's `/proc/self/exe` is not served on x86 at all today;
#2084 owns that readlink. The successor's image is loaded by the shared
resolver, so #2084's executable object is where the identity belongs; this
change adds no path snapshot.
