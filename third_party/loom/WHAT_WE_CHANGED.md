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
| A `swap`, a `fetch_add` and a `compare_exchange` that succeeds always took the newest value | They take any that a load may see, unless another has taken it. They then come right after it | `rt/atomic.rs` |
| `with_mut` and `unsync_load` returned the value that was stored last | The newest one, which may be another. If nothing says which of two is newer, each has its turn | `rt/atomic.rs` |
| An acquire fence took over what came before every store that its thread had *heard of* | Only those that the thread itself has read | `rt/atomic.rs` |
| `Arc::strong_count` also acquired | It is a relaxed load, as in `std` | `rt/arc.rs` |
| It forgot all but the last 7 values of an atomic | 32. If a thread may still read one that has to go, the model stops and says so | `rt/atomic.rs` |
| It didn't know that nothing comes between a value and the `fetch_add` that took it, so a store could get lost | One table of which store comes before which | `rt/order.rs` |
| An `unpark` could end a `join` | A token is only for `park` | `rt/park.rs` |
| When a model failed with a lock held, the process stopped before it could say why (with generator 0.8.17) | The stacks of the other threads are left alone | `rt/scheduler.rs` |

Without the first and the third fault, two threads that spin with `yield_now` can take turns for ever.
So at its fifth yield a thread waits for whoever could have run all that time and never did. That
is the fair scheduler of Musuvathi and Qadeer, *Fair stateless model checking*, PLDI 2008
(`rt/fair.rs`).

A thread's stack is used again in the next order (`rt/scheduler.rs`). That changes no order, and a model
takes about a quarter of the time.

`thread::give_way` is new. It's for a thread that lets go of its CPU and waits for nobody: others may go on there, and
nobody has to. With a limit on forced switches, a switch there doesn't count. If nobody else can go on, that holds for
the first step before which somebody can. So a model that gives way instead of yielding loses no order, as long as all
that its threads share is loom's. `yield_now` is only for whoever waits.

Four things are no longer done twice, and that changes no order either. A model takes about 30 % less time.

- An order goes the same way as the one before it until the last branch. What others may have to do earlier
  is noted there already, so nobody looks for it again (`rt/execution.rs`).
- `rt/order.rs` works out what follows only from what is new.
- An atomic has room for as many values as it has had, and not for 32 from the start (`rt/atomic.rs`).
- What belongs to a thread is found by comparing addresses, without a hash (`rt/thread.rs`).

`Builder::every_order` is new. It switches the search for short cuts off, so that a test can compare.

## What it still doesn't try

- **Load buffering:** a thread's load that changes places with a later store of its own. arm64 may do
  that.
- **A `compare_exchange_weak` that fails for no reason.**
- **What a single `yield_now` hides.** Whoever yields lets somebody else make a step first, if anybody can
  go on. If that step is a load, it comes too early to see what the first one stores after its yield. And
  a value that a thread saw before it yielded doesn't come again once there is a newer one. Loops that
  wait need this: without the first half, scenarios of `carrick-sync` that take a second hadn't finished
  after a minute. So a model should yield only where it waits.
- **A thread that yields five times** while another, which could go on, doesn't move.
- **Locks, tokens and counts that look old.** Each step on them comes before or after each other one, and
  sees all that came before. So `try_lock` never fails because of a lock that is already open again, and
  `strong_count` never returns an old number.
- **Condvars, but for the simplest use.** `notify_one` wakes whoever waited first, nobody wakes for no
  reason, and a notification brings with it what came before it. `std` promises none of that.
- **More than five threads.** It stops and says so.
- **Dropping an `mpsc::Receiver` isn't a step.** A `send` after it isn't tried.

Some answers are false alarms. They cost time, and never hide a mistake:

- `SeqCst` loads and stores count as acquire and release. So a load can return what a `SeqCst` one may not,
  and an atomic can end with a value that no one order of all `SeqCst` stores leaves there. A `SeqCst`
  *fence* does what the standard says.
- `rt/order.rs` doesn't know all that loads and fences say about two stores which nobody has compared.
- `Condvar::wait` uses up an `unpark`, and the `park` that it was for then never ends.

## How we know

`cargo test -p loom` runs loom's own tests, and two of ours:

- `known_answers`: 32 tests with small programs whose outcomes we know by hand. 0.7.3 fails 23 of them.
- `random_programs`: always the same few hundred. Their outcomes are compared with what the C++ standard
  allows, which `standard.rs` works out without loom, and with really trying every order.
  `RANDOM_PROGRAMS=5000` tries more.

`src/mistakes.rs` lists faults that CI plants again, one at a time, and which of these tests must notice.
Whoever finds another adds it there. That is the only thing here that needs a crate of ours.
