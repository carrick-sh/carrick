# Production executor witness handoff for #3990

The ignored rows run on the production carriers. The result fields below
are the proposed wire points for the layers that own the receipts. They
must be backed by the named production events before the corresponding
rows can be enabled.

## #3988 (L2a)

The hosted runtime recipe only passes a libtest name filter. Use
`suite=runtime`, `tests=a64_soft_run`, and
`filter=dispatch_l2a_ignored_witnesses` to run the four ignored rows as a
group. The explicit test launcher invokes the same libtest binary with
`soft_run_l2a_ --ignored --nocapture --test-threads=1`. On an ARM64 host
the four fixture ELFs also run directly as native oracles.

For the idle case use the L2a run record's `terminal_owner` value
`idle_root_exit`. It must be derived from the receipt after
`service_idle_stop` has accepted its actual `NativeRootExit` through
`IdleRootExit::settle`. The idle fixture parks the leader on a futex and
requires both the Linux result of the sibling's `exit_group(61)` and
the idle receipt.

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

Add a one-shot, run-scoped control under `carrier-pool-test-control` on
the shared CPL0 root exec venue. Pass it through the real KVM and soft x86
pool preparation. Consume it at
`Cpl0ImageReplacement::install_image`, after:

1. The real exec owner has authenticated the ring's committed root exec
   settlement and `serve_root_exec` takes it.
2. `arm_no_return` has entered the no-return phase and consumed the
   predecessor's execution lease.

Inject an image-transition error at that stage by returning the venue's
typed terminal failure. Use the existing transaction driver to return
`Some(killed)` and the existing publication path to end the run. Expose a
consumption observation for this control and capture the process terminal
and run terminal before projection to the shell code. Assert the control
fired once, the successor marker was absent, the guest and run terminal
both carry SIGSEGV, and the core-dumped bit is false when no core receipt
was published. Restore the hard-coded `true` at the publication site as
the deletion-of-receipt mutant. The real-loader control and typed
terminal assertion are essential for distinguishing the target from an
ordinary fault or an executor teardown error.

Modern Linux sends SIGSEGV for an exec failure past the point of no
return. The shell status alone cannot report whether a core was dumped.
See [execve(2)](https://man7.org/linux/man-pages/man2/execve.2.html) and
[wait(2)](https://man7.org/linux/man-pages/man2/waitpid.2.html).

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
