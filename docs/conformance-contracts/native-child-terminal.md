# Terminal native child (`process.native.terminal-child`)

A carrier service wake preserves the distinction between a completed syscall
and a parked operation. The VM-free `carrier_work_*redrives_parked_wait4*`
witnesses park a blocking parent wait4, exit the child, then interpose a real
CarrierWork ticket before the parent resumes. Both supplied and cancelled
ACKs must re-drive the retained wait owner, copy status once, return the child
PID and refuse a second reap with ECHILD (10). Readiness alone is never a
completed wait result. Completed syscall results remain retained separately.

Plain process wait/IPC parks also publish `OwnerContinuation(Syscall)` on the
scheduler record. Host materialization preserves arguments and re-enters the
saved instruction; fresh dispatch consumes the retained operation before
invoking a new syscall. `blocking_wait4_reenters_its_owner_after_host_materialization`
binds the parked disposition to that fresh-entry owner and exact status copy.
A closing participant still follows its terminal owner rather than wait/IPC.

Linux authority is exit(2)/wait(2): release the child's resources before
notification, retain the parent's wait, and consume its terminal status once.
The VM-free ARM production service witness
`arm_terminal_child_retirement_and_parent_handback_once` was red on main:
the child became reapable while ARM `retire_mm` performed zero retirements.
Its parked-parent case also requires the runtime handback venue when no guest
slot can place the parent. It asserts one accepted retirement and one host
handback, resumes the original wait with the child's status, and refuses a
second reap with -10/ECHILD.

The shared entry transition retains the exact task, execution generation, MM
and thread generation in CPU-slot terminal custody before the freed record can
be reused. A new slot entry invalidates that custody.
`terminal_retirement_cannot_retire_a_reused_record_or_slot_generation` proves
record reuse preserves the released authority, while a stale generation cannot
retire the new slot execution: four stale controls each differ from the
retained custody in exactly one of task, execution generation, MM and thread
generation, so dropping any one comparison admits a stale retirement. It also
refuses completion authority while
that CPU still has the child's MM installed; the host additionally validates
the hardware maintenance root before a parent handback.
`unplaceable_parent_host_handback_consumes_one_park`
asserts one host wake, no remaining queue entry, and zero duplicate handbacks.
Authentication reads one exact CPU-slot authority and one committed child root;
there is no population scan, polling, syscall redispatch, or timeout change.

The ARM physical crossing checks the retained committed root incarnation and
live hardware root before accepting the existing child-retirement wire record.
Physical table stock stays quarantined; its reclamation belongs to the next
stock slice. The zone ABI signature changes with the retained custody storage,
so signed verification needs fixtures admitted against the new input identity.
VM-free Linux tests do not prove the ARM HVC, hardware root switch, full process
adoption, or native ARM runtime ratio. Those gates remain director-owned.

Final entry recycling also belongs to the scheduler's notification retirement
owner. A terminal reservation root can close its source while an earlier
anonymous-edit observer still owns a counted lease. Closing prevents new
admissions; the last borrower finishes destruction and only then makes the
entry reusable. A terminal caller must not call raw `AddressSpaces::free`
while such custody survives. The existing ARM in-ring wait4 wake binding now
retains a child lease across the production fork-child `exit_group`, checks
that terminal admission is closed, and requires entry removal after release.
The same fixture covers a live sibling waiter and physical retirement. It
reproduces `retire MM notification source before entry` before the correction.
ARM and x86 use the same `retire_closed_space` drain and sched-core owner.
This witness does not attribute the separate signed EntryBinding or tgkill
failures, or replace the director's signed population comparison.

## An exit beside a relative's fork (#4386)

A fork reserves the forking process in the process graph for as long as it
prepares the child's MM. An exit must reserve four kinds of process: itself,
each child, the process that adopts its orphans, and a parent that reaps
automatically (`SIGCHLD` ignored, sigaction(2)). Linux orders the two on its
own locks, so neither call may fail or end the run because of the other.

The exit admits its topology, settles its close and publishes in one graph
hold (`try_publish_exit`). If the topology is reserved, nothing has changed
yet: no published status, no reparented child, no `SEM_UNDO` applied, no MM
retired. The exit enrols on that reservation's release under the same hold,
samples its channel, and parks only if the channel has not moved. The fork
publishes the release after it commits or rolls back.

An exit whose topology is free first undoes its semaphores, then publishes in
a second hold, because the IPC lock and the graph lock never nest. So a child
that sees its new parent already finds the unit its old one held, as on
Linux: 6,000 rounds of a child that takes it the moment `getppid` changes
never missed there. A fork that starts between the two holds makes the exit
wait after its undo, which looks the same as a slow exit.

Work is bounded without a retry count. A waiting exit claims the process it
waits for, and a claimed process starts no new fork until that exit ends, so
each relative blocks one exit at most once. A claim holds back forks only:
the claimed process still reaps with `wait4`. A fork that holds a reservation
never parks, so held-back fork, waiting exit, running fork has no cycle.
The container's first process is the one exit whose relatives can grow while
it waits, because it adopts orphans. It claims every process, so it waits
only for forks already running; its end ends the others (pid_namespaces(7)).

`exit_beside_fork.c` repeats each overlap in a real guest and compares it
with native Linux: an ignoring parent that forks without waiting, a subshell
that exits while its background child forks, and the same killed by
`SIGKILL`. A container's first process that exits while its children fork has
only the deterministic witness, because a run that ends with processes still
running can hang in teardown (#2955).
