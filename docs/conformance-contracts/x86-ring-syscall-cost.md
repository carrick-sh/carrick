# `kernel.x86.ring-syscall-cost`

A syscall the x86 CPL0 ring serves, with no signal or terminal work owed at
its return, enters the shared Linux process runtime once: to dispatch. #3229
found every x86 ring syscall costing about 2.5 us against 0.25-0.30 us native,
and about 1.3 us of it was a second process entry at the return-to-user signal
checkpoint that found nothing to do.

## Invariant

The return checkpoint enters the process only when the shared
`signal_delivery::ReturnWork` word, read at the return boundary, names work:

- `TERMINAL`: the thread group is closing (`terminal_requested`);
- `SIGNAL_OWNER`: the process owner holds return work for this member (a
  pending unblocked signal, a retained delivery, a suspend mask, an
  interrupted wait, a forwarded-wait mask, a host exit request);
- `IN_ZONE_SIGNAL`: an in-zone standard signal is staged on the control slot;
- `INGRESS`: the host published external signal ingress;
- `UNREGISTERED`: the thread has no zone record yet;
- `ISA`: an ISA mechanic (ARM's synthetic owner-cancel entry or forwarded
  `EINTR`). x86 has none on the syscall return.

The word is read after the carrier's WORK and RETURN doorbells, so a signal
the host publishes while servicing them is delivered at this return.

## Witness

`carrick-vmm-kvm/tests/cpl0_syscall_cost.rs` runs the root fixture
`native_root_syscall_exits.S` (rounds of `getppid` and an `rt_sigprocmask`
copy-out) at 256, 2048 and 16384 rounds and reads the guest kernel's
`Counters::process_entries` by `ProcessEntrySite`. Between scale points,
dispatch plus syscall-return entries grow by at most one per syscall. On main
before the fix the slope is exactly two (one dispatch and one return entry per
call).
