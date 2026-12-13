# Production executor witness handoff for #3990

The ignored rows run on the production carriers. The result fields below
are the proposed wire points for the layers that own the receipts. They
must be backed by the named production events before the corresponding
rows can be enabled.

## #3988 (L2a)

The hosted runtime recipe only passes a libtest name filter. Use
`suite=runtime`, `tests=a64_soft_run`, and
`filter=dispatch_l2a_ignored_witnesses` to run the three ignored status controls as a
group. The explicit test launcher invokes the same libtest binary with
`soft_run_l2a_ --ignored --nocapture --test-threads=1`. On an ARM64 host
the three fixture ELFs also run directly as native oracles.

The idle root-exit settlement and its separate fixture belong to #3995.
These three rows compare Linux status and boundary markers after shell
projection; they do not prove typed signal ownership.

## #3989 (L2b)

Reuse the real loader and the existing KVM fixture pair
`native_root_exec.S` and `native_root_exec_successor.S` in
`crates/carrick-vmm-kvm/tests/fixtures`. The latter writes
`root-exec-ok\n` only if the replacement entered user mode. The unarmed
control should reach that marker and exit 0.

The existing `Cpl0PoolTestControl::injected_death` variant
`AfterExecSealed` returns a carrier error while the ring seal is still
unadopted. The existing
`exec_sealed_then_executor_death_drains_at_carrier_exit` test asserts
that state. This injection never drives the `Some(killed)` branch in
`Cpl0ExitService::service_loaded_stop`.

This section is a fixture handoff only. #4001 owns the executable
post-adoption witness,
`crates/carrick-vmm-kvm/tests/cpl0_executor_death.rs::root_exec_killed_past_no_return_claims_no_unpublished_core`.
Its production KVM pool test observes the adopted seal, successor absence,
and completed guest status 11 without the unpublished core bit. Replacing
the publication with status 139 makes that test fail (expected 11, got 139).
#4006 adds no independent L2b behavioral witness.

## #925 (L3b)

The fixture holds a runnable fork child while the root is blocked on the
host pipe. The test only supplies the wake byte after the child's
marker. Linux exits 42 after the root reads the byte and `wait4` reports
the child killed by SIGKILL.

The production run report must count an actual KVM idle kick against the
switched record sampled from that CPU's real slot. The next load can
only follow authenticated settlement of that same record, and delivery
of the owed kick is a separate event. The provisional fields are
`idle_kicks_with_switched_record`, `idle_kicks_settled_before_load`, and
`idle_owed_kicks_delivered`. If scheduling permits the workload to finish
without that kick, use a test-control one-shot on the armed **idle**
entry, gated on a live switched record in that slot. Use the existing
kick handle against the actual idle vCPU and let the next `KVM_RUN`
produce the stop. The loaded-pre-entry and off-root probes observe a
different lane. A synthetic `CarrierRunExit::Kick` supplies none of the
required evidence.

## #1059 (L3c)

There are two separate fixture invocations so an epoll run cannot
satisfy its handback requirement with a handback from a pipe-only run.
The per-syscall counters attribute the handback to `read` or
`epoll_pwait`, even if another syscall in that invocation uses a handback.
Both fixtures run natively and pin stdout and exit status. The epoll
fixture also pins a 64-bit event cookie. Its destination is prefaulted.

Export the CPL0 host IPC handback count at
`report.execution_witness.ipc_handbacks` and the per-syscall counts in
`report.execution_witness.ipc_handbacks_by_syscall`. A qualifying operation
is handed back with authenticated IPC custody and served by the shared IPC
step. A ring-only completion, raw host syscall forward, or page supply
exit cannot increment this counter. The current native IPC venue's
`IpcExecution::hand_back` is a no-op, so the guest protocol alone cannot
establish that production took this path. If needed, put the one-shot
boundary in the real park/transfer decision for the selected syscall
after the operation token is obtained. Preserve the token and let the
normal carrier and shared IPC owner settle it. A manually fabricated
IPC operation would exercise a different path.
