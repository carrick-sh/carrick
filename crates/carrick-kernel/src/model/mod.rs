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
//! **What it can't see:** memory's atomics, which aren't loom's but for the bits that say who gives, and an alert that is posted or read with a too weak order.
//! Interrupts and the order of the run queue, because the CPU and the scheduler here have neither. Whose reason counts if
//! two end a process, because no scenario asks. And a child that a CPU takes while its parent's call or a kill still goes on:
//! here it begins only when the others have stopped. The lists of mistakes name other tests for these.
//!
//! | Meeting | Where |
//! |---|---|
//! | 9, a fork beside a kill; 10, a fork beside its container's end | `forks.rs` |
//! | 20, a signal to a group beside a fork, and 9 with a kill of a whole group | `groups.rs` |
//! | 14, an exit beside a fork, an exec, an exit or a wait of a relative; 25, the same beside process 1's own end | `exits.rs` |
//! | 16, `exec` beside a kill | `execs.rs` |
//! | an exit beside its parent's sleep, if that one has a handler for SIGCHLD (#4825) | `sleeps.rs` |
//! | a space that a child gives back, beside its lender's sleep and that one's end (`SLICE3.md` 3.11) | `lends.rs` |
//! | a sleep at a number in memory, beside a store and a wake, a time and a kill, or a move to another number (`SLICE4.md` 4.5) | `futexes.rs` |
//! | several threads in one process: one that comes, one that goes, an end, and one that wants to be alone (`SLICE4.md` 5, 1 to 9) | `threads.rs` |
//! | a table of descriptors, beside a close, a call that has the file, and a fork's copy (`SLICE4.md` 4.14) | `open_files.rs` |
//! | the one place that picks who ends when memory runs out, before its code (#4980) | `picks.rs` |
//! | a memory that ends with all that have it, beside a child that joins it, an `execve` out of it, and threads that were killed long ago (#4980) | `ends.rs` |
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

/// What `linux_family`, `signal` and `open_files` take from their own crate.
mod instead {
    /// As in `carrick_wire`, but its mistakes are in the list of `carrick-guest-linux`.
    macro_rules! wrong {
        ($name:ident) => {
            carrick_wire::planted()
                == carrick_wire::mistake_number(concat!("carrick_guest_linux::", stringify!($name)))
        };
    }
    /// They need a fake CPU.
    macro_rules! tests_beside {
        () => {};
    }
    /// One at a time, so that others come in between.
    macro_rules! fewer_in_the_model {
        ($how_many:expr) => {
            if $how_many > 1 { 1 } else { $how_many }
        };
    }
    pub(super) use {fewer_in_the_model, tests_beside, wrong};
}
use instead::{fewer_in_the_model, tests_beside, wrong};

/// Runs each in both modes: `many`, with a lock for each gate, and `ships`, with the locks as the kernel has them ([`Loom`](platform::Loom)).
/// One limit is for both, or each has its own. That of `ships` is never the lower one.
macro_rules! scenarios {
    ($($name:ident = $order:expr, $limit:expr;)*) => {
        scenarios! { $($name = $order, $limit, $limit;)* }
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

#[path = "../../../carrick-guest-linux/src/about.rs"]
#[expect(dead_code, reason = "no scenario asks about a process")]
mod about;
mod alone;
mod ends;
mod execs;
mod exits;
mod family;
mod forks;
mod futexes;
mod groups;
mod heap;
mod launches;
mod lends;
#[path = "../../../carrick-guest-linux/src/family.rs"]
#[expect(dead_code, reason = "no scenario asks about a process")]
mod linux_family;
mod machine;
mod memory;
mod names;
mod open_files;
mod picks;
mod plain;
#[path = "../../../carrick-sync/src/model/platform.rs"]
#[expect(dead_code, reason = "`carrick-sync`'s own scenarios use more of it")]
#[expect(
    clippy::disallowed_methods,
    reason = "each step of a scenario begins a stack"
)]
mod platform;
#[path = "../../../carrick-guest-linux/src/signal/state.rs"]
#[expect(dead_code, reason = "no scenario writes a handler's frame")]
mod signal;
mod sleeps;
mod threads;
mod turns;
mod visits;
mod wall;
mod worked;
use linux_family::Remains;
/// How long a program's first stack is. No order depends on it.
const STACK: usize = 8 << 20;

/// Whoever is queued sees what was done before it.
fn queues() -> Ordering {
    Ordering::SeqCst
}
/// `carrick-sync` has a planted mistake here.
fn lock_comes_first() -> bool {
    true
}
