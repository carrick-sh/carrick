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
