# The wait primitive, checked (#4403)

A spike. It asks whether the one way to wait in `docs/design/core.md` 3 is correct
in every order of events, and what it costs. It is an experiment, not a finished crate.

## Invariants

Each is an assertion that runs in every model execution, and in the real-thread stress.

| | Invariant |
|---|---|
| **I1** | A wait is ended by exactly one claim. Nothing changes a word that is already `Woken` except its alert bits. |
| **I2** | When a gate's lock opens, no enrolled, unclaimed waiter could go. (In a FIFO gate: the first one couldn't.) |
| **I3** | The result names the winner: a value if and only if a gate won; `TimedOut` only at or after this wait's own deadline; `Killed` or `Attention` only with that alert posted and accepted. |
| **I4** | Nothing is lost or made up: every `take` is returned by exactly one wait. |
| **I5** | A sleeping thread is queued to run exactly once, and only after its registers are saved. |
| **I6** | Outside a wait, a thread is enrolled nowhere: on no gate and no clock. |
| **I7** | No thread sleeps while an alert it accepts is posted. |
| **I8** | A committed wait ends only with the answer, even for a killed thread. |
| **I9** | A requeue moves only live waiters, and they keep their deadline. The wake counts add up to the waiters that returned 0. |
| **I10** | Nobody overtakes the first live waiter of a FIFO gate. |
| **I11** | From "this process has stopped" until it is continued, none of its threads runs user code, and a kill still ends them. |
| **I12** | Nobody touches a waiter's node after its wait has returned. |

A lost wake-up is a thread that sleeps for ever. The model checker reports that by itself, as a deadlock.

## Running it

```
cargo test --test model                 # 25 scenarios twice, 24 planted bugs, about a minute
MODEL_FULL=1 cargo test --test model    # no limit on switches: hours, and one process per scenario
cargo test --release --test threads     # real threads, 15 seconds
cargo run --release --example measure   # against std, about a minute, on a quiet machine
cc -o facts native/facts.c && ./facts   # what Linux does, black box
```

To see one failure as an order of events, name the scenario, the bug, late queueing, and the
number of forced switches (`all` for no limit):

```
MODEL=next_wait:11:false:4 cargo test --test model -- --ignored --exact child --nocapture
```

## What has been explored

An order is one complete run: who goes when, and which value each relaxed load returns. The quick
suite limits the large scenarios. These are the largest runs done so far, on 2026-12-22, all
without a failure:

| Scenario | Orders | Limit on forced switches |
|---|---:|---|
| `requeue_timed_out` | 16,380,126 | none |
| `requeue_deadline` | 7,813,046 | none |
| `requeue_same_gate` | 3,236,628 | none |
| `signal` | 2,283,969 | none |
| `fifo_quits` | 2,017,295 | none |
| 15 others | up to 828,034 each | none |
| `stop_continue`, `stop_kill` | 5,533,688 and 5,554,660 | 5 |
| `stop_race` | 4,776,826 | 4 |
| `wake_all` | 3,476,153 | 6 |
| `exec_exit_group` | 2,626,194 | 6 |

No planted bug needed more than 4. Queueing after the lock opens was run at the quick limits only.

## Why loom

It runs the real code, and explores weak memory as well as thread order. `carrick-model` steps
through whole operations one after another, so it can't see a missing `Release`. `shuttle` picks
schedules at random and treats every atomic as sequentially consistent. Loom is MIT licensed.
It doesn't explore load buffering, so a pass isn't a proof for every C11 execution.

## Where the code differs from the design

| | Design | Here | Shown by |
|---|---|---|---|
| Deadlines | Silent on cancelling a timer | The clock is a gate. The waiter leaves it before it returns | `timer_claims_late` |
| `wait_any` | Returns if an alert is already posted | Tries each gate once first, as `ppoll` does | `any_refused_blind`, `native/facts.c` |
| `requeue` | Locks both gates | Locks one if they are the same. Checks, wakes and moves in one hold | `locks_one_gate_twice` |
| Results of `wait_any` | `(index, got)`, which can't be typed for different gates | The index. Each `Watch` keeps its own result | the compiler |
| The word | Holds a 16-bit index of the winner | Holds only gate, clock or alert. The node that won has the result | — |
| Queueing granted threads | Inside the gate's lock | Either way | `late::*`, `measure wake` |

The design explains saved registers by the run queue's lock. That lock belongs to whoever claimed
the thread. What carries the registers to the claimer is the word: `park` must release, and
`claim` and `post` must acquire. No scenario needs more than relaxed ordering anywhere else.

`veto` in `wait_unless` runs before the wait is armed. If it changes the state and a kill then
refuses the wait, the change stays. The stop count in `stop_then` depends on knowing that.
