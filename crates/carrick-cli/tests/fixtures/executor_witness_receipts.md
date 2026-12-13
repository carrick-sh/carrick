# Production executor witness handoff for #3990

The ignored rows run on the production carriers. The result fields below
are the proposed wire points for the layers that own the receipts. They
must be backed by the named production events before the corresponding
rows can be enabled.

## #3988 (L2a)

The hosted runtime recipe only passes a libtest name filter. Use
`suite=runtime`, `tests=a64_soft_run`, and
`filter=dispatch_l2a_ignored_witnesses` to run the three ignored status controls as a
group. The explicit test launcher invokes the same libtest binary ten times under
`CARRICK_ALLOW_LOAD=1` with a separate host load thread, using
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

The CLI row captures one live zonedump at the child marker, before
releasing stdin. It checks that the parent has a retained host-read record
and the physical peer holds the switched child record. It then verifies the
native and guest wake/reap protocol. This is a workload control; it does
not claim the peer has reached a physical idle stop at the snapshot.

#4008 (for #925) owns the authenticated occupied-idle proof, including the actual KVM
kick, same-slot settlement, owed-kick delivery, and deletion mutants. The
production KVM pool test is
`crates/carrick-vmm-kvm/tests/cpl0_initial_mm.rs::idle_kick_with_switched_native_record_settles_before_next_load`.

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
