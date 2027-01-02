//! The model `families` of `SLICE2.md` section 5: processes that fork, become another program, end and are ended. Each
//! scenario takes all orders of what it lets meet, or those with a few forced switches: its line says which.
//!
//! **It runs the kernel's own code,** from [`launch`](crate::Kernel::launch) to a thread's last act, with
//! `carrick-mem`'s own memory. The CPU and the scheduler are the model's: `machine.rs`. Each loom thread is a CPU.
//!
//! **There are two personalities.** `plain.rs` is neutral and has only what the core's own rules need. `family.rs` is for the scenarios
//! about rules of Linux's: it runs Linux's own `family.rs` and `signal/state.rs`, compiled in here by their paths. Those scenarios are on
//! their way out of this crate, and nothing new belongs there (#5337).
//!
//! **A personality has its own scenarios beside its own code,** as Linux has in `carrick-guest-linux/tests/model`. The feature `model`
//! gives it the machine and [`scenarios!`]. Only tests ask for that, and the kernel that ships is built without it.
//!
//! **What it can't see:** memory's atomics, which aren't loom's but for the bits that say who gives, and an alert that is posted or read with a too weak order.
//! Interrupts and the order of the run queue, because the CPU and the scheduler here have neither. Whose reason counts if
//! two end a process, because no scenario asks. And a child that a CPU takes while its parent's call or a kill still goes on:
//! here it begins only when the others have stopped. The lists of mistakes name other tests for these.
//!
//! The count in a `Ref` is one of memory's atomics. So two CPUs that only meet there look independent to loom: it may leave out an order, and with
//! `every_order` it may call the end of an object a race. With a count of loom's, `shown`'s `a_thing_goes_while_it_has_a_rest` has neither.
//!
//! | Meeting | Where |
//! |---|---|
//! | 9, a fork beside a kill; 10, a fork beside its container's end | `forks.rs` |
//! | 14, an exit beside a fork, an exec, an exit or a wait of a relative; 25, the same beside process 1's own end | `exits.rs` |
//! | 16, `exec` beside a kill | `execs.rs` |
//! | an exit beside its parent's sleep, if that one has a handler for SIGCHLD (#4825) | `sleeps.rs` |
//! | a space that a child gives back, beside its lender's sleep and that one's end (`SLICE3.md` 3.11) | `lends.rs` |
//! | a sleep by a key, beside a store and a wake, a time and a kill, or a move to another key (`SLICE4.md` 4.5), and a wake or a move of several holds (#5337) | `by_key.rs` |
//! | several threads in one process: one that comes, one that goes, an end, and one that wants to be alone (`SLICE4.md` 5, 1 to 9) | `threads.rs` |
//! | a sleep that ends at another CPU, beside a page that shows the time (#5402) | `clock_page.rs` |
//! | somebody waits until a process has used so much CPU time, beside CPUs that look, ring, begin and end a turn (`SLICE5.md` 5.8 b) | `bells.rs` |
//! | a process that begins empty inside a container, beside a kill of its maker or of itself, and the container's end (#5219) | `inside.rs` |
//! | the one place that picks who ends when memory runs out, before its code (#4980) | `picks.rs` |
//! | a file in memory gets shorter, beside programs that have it mapped, before its code (#5439) | `cuts.rs` |
//! | a memory that ends with all that have it, beside a child that joins it, an `execve` out of it, and threads that were killed long ago (#4980) | `ends.rs` |
//! | more are due at a CPU's clock than one hold lets go (#5400) | `rests.rs` |
//! | a page that comes back into its CPU's pocket, beside somebody who wants memory (#5401) | `pockets.rs` |
//! | threads that have to stand still: two halts, one that comes or goes meanwhile, a kill (`SLICE5.md` 5.5) | `halts.rs` |
//! | something that is watched, beside whoever takes it, a second one, and every kind of end (`SLICE5.md` 5.7) | `lookouts.rs` |
//! | what is shown of a thing, beside a newer change, whoever looks, and the kernel's thread (`SLICE5.md` 5.7) | `shown.rs` |
//! | a board that two threads change, with more who wait than one hold looks at | `boards.rs` |
//! | a pipe's end, beside a close, a kill, a pause and somebody who only watches (#5219) | `pipes.rs` |
//! | an operation on a pipe that goes on after its call has returned, before its code: beside news, a cancel, the last handle, the end of its program and an exec (#5219) | `operations.rs` |
//! | one that wants to be alone, beside two others or beside memory that is lent (`SLICE4.md` 4.9) | `alone.rs` |
//!
//! The lists in `src/mistakes` say what each scenario must notice.
use carrick_sync as sync;
use std::sync::atomic::Ordering;

/// Something that a thread has done, for the story that a failing scenario tells. `platform.rs` calls it.
macro_rules! note {
    ($what:expr) => {
        carrick_model::note($what)
    };
}

/// Runs each in both modes: `many`, with a lock for each gate, and `ships`, with the locks as the kernel has them ([`Loom`](platform::Loom)).
/// One limit is for both, or each has its own. That of `ships` is never the lower one.
#[macro_export]
macro_rules! scenarios {
    ($($name:ident = $order:expr, $limit:expr;)*) => {
        $crate::scenarios! { $($name = $order, $limit, $limit;)* }
    };
    ($($name:ident = $order:expr, $many:expr, $ships:expr;)*) => {
        /// One order of each.
        struct Holds<const SHIPS: bool>;
        impl<const SHIPS: bool> Holds<SHIPS> {
            $(fn $name() { whole($order) })*
        }
        mod many { carrick_model::scenarios! { $($name = super::Holds::<false>::$name, $many;)* } }
        mod ships { carrick_model::scenarios! { $($name = super::Holds::<true>::$name, $ships;)* } }
    };
}

#[cfg(test)]
#[path = "../../../carrick-guest-linux/src/about.rs"]
#[expect(dead_code, reason = "no scenario asks about a process")]
mod about;
#[cfg(test)]
mod alone;
/// What `about.rs` takes from Linux's own crate. No scenario here has a file.
#[cfg(test)]
mod at_file {
    use carrick_mem::{Pooled, Sys};
    use carrick_sync::{At, Drain};
    use std::marker::PhantomData;
    /// Nobody makes one here.
    pub(super) struct Running<S: Sys>(PhantomData<fn() -> S>);
    impl<S: Sys> Pooled for Running<S> {
        fn last(&mut self, _: &mut At<'_, Drain>) {}
    }
}
#[cfg(test)]
mod bells;
#[cfg(test)]
mod boards;
#[cfg(test)]
mod by_key;
#[cfg(test)]
mod clock_page;
#[cfg(test)]
mod cuts;
#[cfg(test)]
mod emptied;
#[cfg(test)]
mod ends;
#[cfg(test)]
mod execs;
#[cfg(test)]
mod exits;
#[cfg(test)]
#[path = "../../../carrick-guest-linux/tests/model/family.rs"]
#[expect(dead_code, reason = "most scenarios that use it are beside it")]
mod family;
#[cfg(test)]
mod forks;
#[cfg(test)]
mod halts;
#[cfg(test)]
mod heap;
#[cfg(test)]
mod hidden;
#[cfg(test)]
mod inside;
#[cfg(test)]
#[path = "../../../carrick-guest-linux/tests/model/instead.rs"]
mod instead;
#[cfg(test)]
mod launches;
#[cfg(test)]
mod lends;
#[cfg(test)]
#[path = "../../../carrick-guest-linux/src/family.rs"]
#[expect(dead_code, reason = "no scenario asks about a process")]
mod linux_family;
pub mod lone;
#[cfg(test)]
mod lookouts;
pub mod machine;
#[cfg(test)]
mod marked;
#[cfg(test)]
mod memory;
#[cfg(test)]
mod named_pipes;
#[cfg(test)]
#[path = "../../../carrick-guest-linux/src/news.rs"]
#[expect(dead_code, reason = "no scenario watches for a signal")]
mod news;
#[cfg(test)]
pub(crate) mod operations;
#[cfg(test)]
mod picks;
#[cfg(test)]
mod pieces;
#[cfg(test)]
mod pipes;
#[cfg(test)]
mod plain;
#[path = "../../../carrick-sync/src/model/platform.rs"]
#[cfg_attr(
    not(test),
    expect(
        unused_macros,
        unused_imports,
        reason = "`go!` is for a crate's own scenarios"
    )
)]
#[expect(
    clippy::new_without_default,
    reason = "a seat is made on purpose, as a thread is"
)]
#[expect(
    clippy::disallowed_methods,
    reason = "each step of a scenario begins a stack"
)]
pub mod platform;
#[cfg(test)]
mod pockets;
#[cfg(test)]
mod rests;
#[cfg(test)]
mod shown;
#[cfg(test)]
#[path = "../../../carrick-guest-linux/src/signal/state.rs"]
#[expect(dead_code, reason = "no scenario writes a handler's frame")]
mod signal;
#[cfg(test)]
mod sleeps;
#[cfg(test)]
mod threads;
#[cfg(test)]
#[path = "../../../carrick-guest-linux/src/signal/told.rs"]
mod told;
#[cfg(test)]
mod turns;
#[cfg(test)]
mod visits;
#[cfg(test)]
mod waiting;
#[cfg(test)]
mod wall;
#[cfg(test)]
mod worked;
#[cfg(test)]
use {
    instead::{fewer_in_the_model, tests_beside, wrong},
    linux_family::{Member, ProcSyscall, Remains},
};
/// How long a program's first stack is. No order depends on it.
#[cfg(test)]
const STACK: usize = 8 << 20;

/// Whoever is queued sees what was done before it.
fn queues() -> Ordering {
    Ordering::SeqCst
}
/// `carrick-sync` has a planted mistake here.
fn lock_comes_first() -> bool {
    true
}
/// The same.
fn a_pause_wants_a_step() -> bool {
    false
}
/// The same.
fn a_pause_does_nothing() -> bool {
    false
}
