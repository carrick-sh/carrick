Part of #4350. Closes #4362. Part of #3948.

Seam: L7b.4 (#3948)

**#4332 goes on top.**

## What was wrong

A blocked thread didn't notice some signals. Its handler never ran, and a program that waits for the handler hung. On Linux the signal ends the wait at once. There were two gaps:

- **Waits the host holds (#4350).** A sibling's signal to a thread blocked in, say, a `read` of an empty stdin woke nobody.
- **Waits the ring holds, when a child exits (#4362).** `SIGCHLD` was queued, but the parent's pipe read or futex wait went on. `kill`, and a child's stop or continue, did interrupt those waits; exit had its own path that didn't.

The review then found two more faults, which the first version of this PR made easy to hit:

- **The wrong thread took the signal.** Every thread that could take it woke, and the first to arrive ran the handler. Linux gives it to one.
- **A timeout started again.** A thread that woke and ran no handler began its relative timeout afresh, so a wait could outlast its timeout for as long as signals kept coming.

The two-thread test the review asked for found a third, on ARM, where the host loads the run's root between kernel calls:

- **The root missed its signals.** Signals sent in a row went to a sibling instead. A root in a guest pipe read was given the signal and slept on (#4366). On main, `kill` leaves such a root asleep too.

## What changes

It is one mechanism, in the code both ISAs share: **a signal that can be delivered ends one thread's wait.**

**One thread, chosen when the signal is queued.** The thread a `kill` names by thread id, then the main thread, then the oldest sibling; the first that can take the signal gets it. `kill`, a child's exit, stop and continue, timers and signals from the host all use this choice. A thread in `sigtimedwait` can take the signals it waits for, although it blocks them. If nobody can take a signal, it stays queued for the thread that unblocks it. All of this was measured on Linux 6.12 first.

"Can take it" includes that the kernel can make the thread look. A root the host loads always looks before it sleeps, so it counts. A ring thread asleep in an uncounted host wait doesn't (#4359).

A process with one thread has nothing to choose, and pays nothing for it.

**A chosen thread that can't take it hands it on.** That covers a thread that blocks the signal, exits or calls `execve` first. The choice is made again under the same lock, and the new thread is woken.

**No handler, no lost time.** What Linux does to a timed wait that a signal ends without a handler, measured on 6.12 and matched here:

| Call | Linux | Before | Now |
| --- | --- | --- | --- |
| `FUTEX_WAIT` | keeps its first deadline | started again | as Linux |
| `ppoll` | goes on with the time left | started again | as Linux |
| `nanosleep`, `clock_nanosleep` | keep their first deadline | kept it across a stop only | as Linux |
| `poll` | keeps its first deadline | as Linux | unchanged |
| `select`, `pselect6` | go on with the time left | as Linux | unchanged |
| the last three, with a timeout the kernel can't write to | `EINTR` | `EFAULT` for `select` and `pselect6` | as Linux |
| `epoll_wait`, `sigtimedwait`, `semtimedop` | `EINTR` | as Linux | unchanged |

`FUTEX_WAIT_BITSET` has an absolute deadline, so it was never affected.

**The restart record is written before the thread can run.** The scheduler calls the code that writes it while it still holds the woken thread, and delivers the thread afterwards. A caller has no way to write it late. `kill` had this race on main.

**Host waits.** The host counts a thread's waits in the control slot it shares with the ring. When the ring gives that thread a signal it checks the count and, if there is a wait, rings the host's existing doorbell. The ring stores the signal and then reads the count; the host stores the count and then reads the signals. All four are `SeqCst`, so at least one side sees the other.

**Ring waits.** The ring ends every wait in ring, whoever loads the thread. It used to end a wait on a pipe or another guest object only for its own threads. A thread the host loads now goes back to the host through the existing completion queue (`cancel_service`).

There is no polling, added timeout or retry.

The states, their owners and the mechanisms reused are in the designs [for this mechanism](https://github.com/carrick-sh/carrick/issues/4350#issuecomment-7945419640), [for host waits](https://github.com/carrick-sh/carrick/issues/4350#issuecomment-7939733942) and [for a child's exit](https://github.com/carrick-sh/carrick/issues/4362#issuecomment-7940951387).

ISA witnesses: arm=a64_soft_run.rs::soft_run_ring_signals_end_the_roots_host_read, a64_soft_run.rs::soft_run_a_childs_exit_interrupts_its_parents_waits; x86=x86_kvm_run.rs::mounted_static_x86_a_childs_exit_interrupts_its_parents_waits

## What it doesn't fix

@@LIMITS@@

## Evidence

@@EVIDENCE@@

## Gates this PR touches

- **Shared layout.** `THREAD_LIFECYCLE_PROTOCOL_VERSION` goes from 25 to 27. The layout pins gain `host_waits` at offset 4 and `native_given` at offset 456. No other offset moves.
- **Existing tests whose expectation changed**, because they pinned the old rule that every eligible thread is woken:
  - `arm_kill_nonleader_recipient` expects one kick instead of two. If the named thread blocks the signal first, it now has to hand it on.
  - The three tests in `terminal_park.rs` about a member that exits with a process signal now check that the signal was *given* to that member, instead of moved to its private queue. The outcome they check is the same: the sibling gets it, in order, and thread signals are dropped.
  - `discard_thread_pending_moves_reserved_process_to_inbox_and_drops_private` is replaced: the private queue it tested is deleted.
  - `futex_stop_interrupt_retains_untimed_ifsarestart_and_timed_never` now checks the exact restart, deadline included.
- **One new ignored row:** `mounted_static_x86_ring_signals_end_the_roots_host_read`, until #4359.
- **Fixture changes since the last review.** The rounds and what they check stay, with these differences:
  - The children of the two-thread cases are forked before the second thread starts, so that #4380 can't hang the ARM row.
  - `awaited` accepts `EINTR` when the second thread beats the waiter to a signal. Linux does that under load (1 run of 24).
  - A retry gives the parent more time to reach its wait, and the `ppoll` that must return `EINTR` waits 10 s instead of 300 ms. The old values made the row depend on the machine's speed.
  - `semtimedop` is checked on x86 only: ARM64 has no `semget` yet (#1091).
  - In the epoll steps of `host_read_signals.c`, the root watches a duplicate of stdin and the sibling waits in `ppoll`. Soft ARM64 refuses the plain forms (#4389).
- No budget, ceiling, known gap or allowlist changes.

🤖 Generated with [Claude Code](https://claude.com/claude-code)
