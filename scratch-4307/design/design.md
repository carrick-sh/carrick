## Design for round 3: a deliverable signal ends exactly one thread's wait

The review of #4370 found that a child's exit can end or lengthen the timed futex wait of a thread that should not have heard the signal. `futex-timed-sibling` is 0 of 10 there and 10 of 10 on native Linux. Two faults add up:

- every thread that could take the signal is woken, and the first to arrive takes it;
- a thread that is woken and runs no handler starts its relative timeout again.

#4370 fixes both here, in the code both ISAs share. This is written before the fix commit.

### What Linux does

Measured on this VM's native x86-64 Linux 6.12 with small C programs (one main thread, four siblings), not read from kernel source.

| Case | Result |
| --- | --- |
| `kill`, a child's exit, a child's stop or continue; the main thread can take the signal | the main thread takes it every time, whether it waits or runs. The siblings' waits go on |
| the main thread blocks it | one sibling takes it, the same one every time |
| every thread blocks it, then one unblocks it | it stays pending; the thread that unblocks it takes it |
| the main thread blocks and unblocks it while 60,000 are sent | 60,000 handled, by the main thread or a sibling |
| threads that can take it exit while 15,000 are sent | 15,000 handled |
| the main thread is in `vfork` and can't act; a second signal arrives | the second signal goes to a sibling |

Not settled: whether a signal sent during `execve` is always handled or always fatal afterwards. My program couldn't tell the two apart, so the `execve` rule below rests on `signal(7)` (pending signals survive `execve`), not on a measurement.

### State of one caught process-directed signal

One owner: the process's signal queue (`SignalResources`), under its one lock. The queue stays shared; the owner records which thread each queued signal is *given* to.

| State | Meaning | Who sees it |
| --- | --- | --- |
| Given to T | T can take it and hasn't yet | only T: its waits, its checkpoint, and the pending word its host waits read |
| Open | queued, but no thread can take it | every thread |
| Gone | taken, discarded by `SIG_IGN`, or flushed by an opposing stop or continue | nobody |

| Transition | Where | What it does |
| --- | --- | --- |
| queued → Given | the enqueue: `kill`, child events, timers, host ingress | the main thread if it can take it, else the first thread that can. A thread that already holds an untaken signal is passed over while another can take this one |
| queued → Open | the same enqueue | nobody can take it |
| Given to T → Given to U, or Open | T's last checkpoint step after a mask change; T arming a temporary wait mask; T's exit; `execve` | same choice again; the caller must wake U |
| Open → Given | a thread unblocks it, at that thread's checkpoint | that thread takes it |
| Given → Gone | T's checkpoint, or `sigtimedwait` | T runs the handler |

"Can take it" means: registered, not exiting, the signal is not in its mask, and the kernel can reach it. The last part matters for a root the host loads (HVF, and soft ARM64 until #4332): such a root can wait on a record its control slot doesn't name (#4366), so nothing could wake it. It is passed over while another thread can act.

**No signal is lost to a mask change.** The queue publishes a thread's pending word, then reads its mask again. The thread stores its mask, then reads its pending word. All four are `SeqCst`, so at least one side sees the other, and whoever does chooses again under the lock. This is the pair `thread_lifecycle.rs` already documents.

`SIGKILL` and signals whose default action ends the process are not given to one thread: they end them all, as today. Default stop and continue keep their job-control owner.

### A thread that is woken and runs no handler

It continues with its first deadline. The interrupted-wait record keeps that deadline, and the call resumes through `restart_syscall`. If a handler runs first, the call returns `EINTR`.

Native results for a stop at 200 ms and a continue at 210 ms during a 300 ms timeout:

| Call | Linux | Here |
| --- | --- | --- |
| `FUTEX_WAIT` with a timeout | ends at 300 ms | **fixed here**: it started again |
| `nanosleep`, `clock_nanosleep` | end at 300 ms | kept across a stop only; **fixed here** for every wake |
| `poll` | ends at 300 ms | already keeps it |
| `ppoll`, `select`, `pselect6` | restart with the time left | already write the time left back |
| `FUTEX_WAIT_BITSET` | absolute | nothing to keep |
| `epoll_wait`, `semtimedop`, `sigtimedwait`, `recv` with a timeout | `EINTR` at 210 ms | nothing to keep |

### The record is written before the thread can run

Today the ring makes the woken thread runnable and then writes its restart record, so the thread can pass its checkpoint first and return a stray `EINTR`. `kill` has this race on main too.

The claim that takes a thread off its futex queue already holds it in an exclusive `Transferring` state. The record will be written in that state: the claim is a token, and only a token that carries the record can be delivered. The late write then doesn't compile.

### Existing mechanisms used

| Mechanism | Now | After |
| --- | --- | --- |
| `refresh_summary`, the one commit point of every queue change | publishes each thread's pending word | also chooses |
| `collect_signal_member_wakes` | wakes every thread that can take the signal | unchanged code; only the chosen thread still sees one |
| `JobEffects`, what an enqueue's caller owes | host doorbell | also "another thread was given a signal" |
| process signals reserved for the thread that saw the host event (#3981) | a second queue per thread | deleted; the host's signals use the same choice |
| `RestartBlock` | sleep, poll | also futex |
| `MemberWaitState.relative_futex_wait` | keeps the deadline over a contended rerun | also filled by the restart |

### Witnesses

- `futex-timed-sibling` on both ISAs (red now), and a case with two eligible threads where one is in a host-held `poll` or `epoll_wait`.
- Unit tests for each transition above, and for the record being present when the thread becomes runnable.
- Mutants that break the choice, the hand-on, the deadline and the record order.

This issue stays open after #4370 for its x86 half, #4359: a signal sent in ring doesn't end a sibling's **host** wait there.



---

**Corrections after the fix (22 December).** The code follows this design, with these differences:

- **`kill(tid)`:** the thread a `kill` names by its thread id takes the signal if it can. Then the main thread, then the oldest sibling. Native Linux does this too.
- **Where the choice is published:** a new word in each thread's control slot, `native_given`, holds the process signals that thread is to take. Waits and checkpoints read it, so a thread that merely could take a signal no longer wakes for it.
- **The restart record** isn't a token. The scheduler writes it through a closure it calls while it still holds the thread in `Transferring`; delivery comes after, in the same function. The caller has no way to write it later.
- **`ppoll`** was listed as already writing its time left. It didn't: a stop and continue started its timeout again (`timed-stop-ppoll`, red on x86 KVM). It now shares one exit with `select` and `pselect6`.
- **A timeout the kernel can't write back** (`ppoll`, `select`, `pselect6`): Linux ignores the fault and returns `EINTR` without a restart. We returned `EFAULT`. Fixed in the same exit.
- **A thread in `sigtimedwait`** counts among those that can take the signals it waits for, although it blocks them. Linux gives a signal to a main thread that waits for it even when a sibling could run the handler (100 of 100), and to the main thread's handler when it's the sibling that waits (21 of 21). The first version of the fix passed the waiter over. The parked wait now owns a claim on its signals; when the wait ends, so does the claim, and a signal the thread was given but didn't take is handed on at its checkpoint.
- **A process with one thread** makes no choice. Its signals stay open, which only that thread can see. The choice starts when a second thread registers, and covers what is queued then. Without this, x86-soft's timer row went over its cost ceiling.
- **Where the choice is kept:** a set of signals in each thread's row, plus their union, instead of a list.

- **A root the host loads is reached, not passed over.** The design says such a root is passed over while another thread can act, because nothing could wake it. That was wrong twice. The host has such a root between any two kernel calls, so signals sent in a row went to a sibling instead. And a root in a guest pipe read did have a record, so it was given the signal and slept on: a hang. Two changes:

  | The main thread | Reached? | Why |
  | --- | --- | --- |
  | runs, is queued or is parked in ring | yes | as before |
  | is loaded by the host, with no ring record or one the host claimed | yes, new | it reads its signals before it sleeps |
  | is in a wait the host holds and counts | yes | the doorbell samples it |
  | is a ring thread the host claimed, in no counted wait | no | it may sleep in the host unseen (#4359) |

  And the ring now ends every wait in ring, whoever loads the thread. Until now it ended a wait on a guest object only for its own threads (`cancel_service`). A thread the host loads goes back to the host through the completion queue that already carried its other hand-backs. Waits the host holds itself are still the host's to end. This also ends such a root's pipe read on soft ARM64 (#4366).
