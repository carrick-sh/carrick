# What we changed in loom

This is [loom 0.7.3](https://crates.io/crates/loom/0.7.3), commit `9d549cd535` of
<https://github.com/tokio-rs/loom>, by Carl Lerche and others. MIT: see `LICENSE`. We have our own copy
because the published one leaves out orders that can happen, and doesn't say so (#4444). A test that
passes "in every order" then proves less than it says.

## What was wrong

| Fault in 0.7.3 | What we do | Where |
|---|---|---|
| It kept one last access for each atomic. A thread that reads and then writes hid that another one had read | The last access of *each thread*. The same for a counted pointer | `rt/access.rs`, `atomic.rs`, `arc.rs` |
| With a limit on forced switches, it also counted a switch away from a thread that can't go on | Only taking the CPU from a thread that could go on counts | `rt/path.rs` |
| A thread that had just yielded wasn't tried at an earlier point | Its yield moves back too | `rt/path.rs` |
| A full fence, `park`, `unpark` and an unlock weren't steps, so nothing could come just before them | They are | `rt/fence.rs`, `park.rs`, `mutex.rs`, `rwlock.rs` |
| A `try_lock` that waited its turn was blocked by whoever took the lock, so it never failed. `try_recv` was no step at all | They go on, and fail | `rt/mutex.rs`, `rwlock.rs`, `mpsc.rs` |
| A `compare_exchange` that fails always saw the newest value | It is a load, and may see an older one | `rt/atomic.rs` |
| It forgot all but the last 7 values of an atomic | 32. If a thread may still read one that has to go, the model stops and says so | `rt/atomic.rs` |
| It didn't know that nothing comes between a value and the `fetch_add` that took it, so a store could get lost | One table of which store comes before which | `rt/order.rs` |
| An `unpark` could end a `join` | A token is only for `park` | `rt/park.rs` |
| When a model failed with a lock held, the process stopped before it could say why (with generator 0.8.17) | The stacks of the other threads are left alone | `rt/scheduler.rs` |

Without the first and the third fault, two threads that spin with `yield_now` can take turns for ever.
So a thread that yields five times waits for whoever could have run all that time and never did. That
is the fair scheduler of Musuvathi and Qadeer, *Fair stateless model checking*, PLDI 2008
(`rt/fair.rs`).

A thread's stack is used again in the next order (`rt/scheduler.rs`). That changes no order, and a model
takes about a quarter of the time.

`Builder::every_order` is new. It switches the search for short cuts off, so that a test can compare.

## What it still doesn't try

- **Load buffering:** a thread's load that changes places with a later store of its own. arm64 may do
  that.
- **A `compare_exchange_weak` that fails for no reason.**
- **A thread that yields more than five times** while another, which could go on, doesn't move.
- **More than five threads.** It stops and says so.
- **Dropping an `mpsc::Receiver` isn't a step.** A `send` after it isn't tried.

`SeqCst` loads and stores count as acquire and release. Only a `SeqCst` *fence* is exact. So the model
can show something that a `SeqCst` load forbids. That is a false alarm, never a missed mistake.

## How we know

`cargo test -p loom` runs loom's own tests, and two of ours:

- `known_answers`: 17 small programs whose outcomes we know by hand. 0.7.3 fails 14 of them.
- `random_programs`: always the same few hundred. Their outcomes are compared with what the C++ standard
  allows, which `standard.rs` works out without loom, and with really trying every order.
  `RANDOM_PROGRAMS=5000` tries more.

`src/mistakes.rs` lists faults that CI plants again, one at a time, and which of these tests must notice.
Whoever finds another adds it there. That is the only thing here that needs a crate of ours.
