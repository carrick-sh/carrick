# carrick-sync

Lock order, and the one way to wait. Everything in the kernel sleeps and wakes through this crate.
The idea is in `docs/design/DESIGN.md` 4.4 and `core.md` 3: whoever changes a state hands the
result to whoever waits for it, in the same lock hold.

This page says what must always hold, and how it is checked. It is an experiment, and passing these
checks isn't a proof.

## What must hold for a thread

| | Invariant |
|---|---|
| **I1** | A wait is ended by exactly one claim. Nothing changes a word that is already `Woken` except its alert bits. |
| **I2** | When a gate's lock opens, nobody in its queue could go. (In a FIFO gate: the first one couldn't.) A clock that has said `ARest` is the exception: I18. |
| **I3** | The result names the winner: a value if and only if a gate won; `TimedOut` only at or after this wait's own deadline; `Killed` or `Attention` only with that alert posted and accepted. |
| **I4** | Nothing is lost or made up: every `take` is returned by exactly one wait. |
| **I5** | A sleeping thread is queued to run exactly once, and only after its registers are saved. |
| **I6** | Outside a wait, a thread is in no queue: of no gate and no clock. |
| **I7** | No thread sleeps while an alert it accepts is posted. |
| **I8** | A wait for something prompt ends only with its result, even for a killed thread. |
| **I9** | A requeue moves only live waiters, and they keep their deadline. The wake counts add up to the waiters that returned a result. |
| **I10** | Nobody overtakes the first live waiter of a FIFO gate. |
| **I11** | From "this process has stopped" until it is continued, none of its threads runs user code, and a kill still ends them. |
| **I12** | Nobody touches a waiter's place in a queue after its wait has returned. |
| **I13** | Whoever sees an alert sees what its poster did before posting it. A thread in user mode is interrupted for it. |
| **I14** | A state that knows its line hears once of each thread that came: by `take`, or by `left`, in the hold in which it goes. |
| **I15** | One thread at most waits beside a queue. It goes only when nobody in the queue can, and never while the first one has been killed and hasn't left yet. |
| **I16** | Where everybody only looks, those at whom nobody has looked since the last change stand in front, and whoever made that change goes on until there is none. |
| **I17** | A queue with an order has a tree beside it, with the same places in the same order. |
| **I18** | A tick lets so many go as fit in a hold, those that were due first before the others. If more are due, it says `ARest`, and only another tick of the same CPU lets them go. Whoever comes and is due already goes alone. |

**A line that a kill ends.** `wait_prompt` is deaf to a kill, because it is short. `wait_unless_killed` is for a line that may take
longer, where somebody may stand who has what others need promptly. A kill ends it, and its result says so: `Killed` is another answer than
"there is nothing for you". A thread that is killed already may stay for what its end needs. Only `Word::kill_at_once` ends that wait.

## What must hold for an object

An object waits through a `Node`, one of its own fields. When it is granted, the node's *errand* goes
on the drain list of the CPU that granted it, and that CPU calls `granted` at its next drain point.

A node is in one of five states. Its own small lock guards them:

| State | In a queue | Has a result | Errand on a list |
|---|---|---|---|
| `Free` | | | |
| `Waiting` | yes | | |
| `Granted` | | yes | yes |
| `Withdrawn` | | | yes: left behind |
| `Again` | yes | | yes: left behind |

| Step | From → to | Also |
|---|---|---|
| `enrol` | `Free` → `Waiting` | the node takes a count on its owner |
| | `Withdrawn` → `Again` | |
| a grant | `Waiting` → `Granted` | puts the errand on this CPU's list |
| | `Again` → `Granted` | it is on a list already, perhaps another CPU's |
| `withdraw` | `Waiting` → `Free` | gives the count back |
| | `Granted` → `Withdrawn` | returns the result |
| | `Again` → `Withdrawn` | |
| | `Free`, `Withdrawn`: no change | |
| the errand runs | `Granted` → `Free` | calls `granted`, then gives the count back |
| | `Withdrawn` → `Free` | gives the count back |
| | `Again` → `Waiting` | |

Every other step stops the kernel. `Withdrawn` and `Again` exist because the errand may be on another
CPU's list, which nobody else may touch.

| | Invariant |
|---|---|
| **O1** | Each result reaches the object once: through `granted` or from `withdraw`, never both and never neither. |
| **O2** | A node that isn't `Free` holds exactly one count on its owner. So the owner outlives its place in the queue, and its errand. |
| **O3** | An errand is on at most one list, and one that is on a list runs once. |
| **O4** | An errand never touches its gate. Once a node has left the queue, the gate may go away. A gate that goes away, moves, or is replaced/swapped with a node in its queue stops the kernel (on drop, or at the next `withdraw` or `check`). |
| **O5** | `granted` runs with no lock held. |
| **O6** | I2, I4 and I10 hold for objects and threads together, in one queue. |
| **O7** | A CPU's list is empty before it sleeps, switches or enters user mode. The kernel sees to that. `DrainList::run` returns only when nothing is left, including what the errands themselves added. |
| **O8** | When every CPU is idle, their `enrolled` counts add up to the nodes in queues. |

**Two calls of `granted` may overlap.** Once an object has enrolled again, another CPU may grant it and
call `granted` while the first call is still finishing. So it enrols last.

## How it is checked

- **The model** (`src/model`) runs this crate under loom, which tries the orders in which threads can
  run, and the values that a relaxed load may return. It is our own copy, because the published one
  skips orders: `third_party/loom/WHAT_WE_CHANGED.md` has the details, and what it still doesn't try. The
  invariants are assertions in every run, and a lost wake-up shows as a deadlock.
  A scenario with too many orders has a limit in its table: it tries every order with at most that many
  forced switches, and says so in its result. Each scenario runs twice: with a lock for each gate, and
  with the locks as the kernel has them, where only objects and nodes have their own. Under `cfg(test)`, `hold_pair` orders two locks by creation number rather
  than address so loom replays stay identical even when heap addresses shift between replays; each
  two-gate scenario runs in both orders.
- **The gate checks itself.** Whenever its lock opens, a build with debug assertions looks at everybody
  in the queue, and stops if I2 doesn't hold or a clock's queue isn't sorted. That also finds a state
  that says too early that it `is_over`. So a scenario only has to
  cause trouble. Only the idle check opens the lock without that: it reports what is wrong and goes on. The
  check touches no atomic, so it gives the model no more orders to try.
- **Many at one gate** (`src/gate/looks.rs`): a thousand wait, and the tests count whom somebody looks at. A
  wake of one looks at one. The same file lets threads come, go and be told in random orders, and compares
  each queue with a simple list. Up to 10,000 are due at one clock, and no hold looks at more than 1,000.
- **Planted mistakes** (`src/mistakes.rs`) show that the scenarios can fail. Each names the scenarios that
  must notice it, and what they say then. `scripts/mistakes.sh` plants them all, one at a time.
- **The storm** (`tests/storm/main.rs`) runs the crate as it ships on real threads, under load. Miri runs
  it too, for the unsafe code. On an Apple M4 (20 minutes per lock mode at `c40a59dc5d`), 1.4 billion
  waits ran with nothing lost. With `park`'s `Release` removed by hand, a 5-minute run per lock mode
  also passed on Arm, so loom holds that ordering; the storm doesn't.

```
cargo test -p carrick-sync                            # all of it, each within its limit
MODEL_LIMIT=4 cargo test -p carrick-sync <scenario>   # another limit: a number, or `all`, which may never end
```

A scenario that fails tells the order of events that it failed in. To see that for a planted mistake, use
the build that has them, and the smallest limit that still shows it, because then the story is shortest:

```
RUSTFLAGS="--cfg carrick_planted -C force-unwind-tables=yes" CARGO_TARGET_DIR=target/planted CARRICK_PLANTED=carrick_sync::TimerClaimsLate \
MODEL_LIMIT=3 cargo test -p carrick-sync --lib many::next_wait
```

Loom doesn't explore load buffering, nor all that can happen beside a `yield_now`. So a pass isn't a proof
for every C11 execution.
