//! The model `families` of `SLICE2.md` section 5: processes that fork, become another program, end and are ended. Each
//! scenario in `forks.rs` and `execs.rs` takes all orders of what it lets meet, or those with a few forced switches: its
//! line there says which.
//!
//! **It runs the kernel's own code,** from [`launch`](crate::Kernel::launch) to a thread's last act, with
//! `carrick-mem`'s own memory. Only the CPU, the scheduler and the personality are the model's: `machine.rs` and
//! `family.rs`. Each loom thread is a CPU.
//!
//! **What it can't see:** memory's atomics, which aren't loom's, and an alert that is posted or read with a too weak order.
//! Interrupts and the order of the run queue, because the CPU and the scheduler here have neither. Whose reason counts if
//! two end a process, because no scenario asks. And a child that a CPU takes while its parent's call or a kill still goes on:
//! here it begins only when the others have stopped. The lists of mistakes name other tests for these.
//!
//! | Meeting | Where |
//! |---|---|
//! | 9, a fork beside a kill; 10, a fork beside its container's end | `forks.rs` |
//! | 14, an exit beside a fork, an exit or a wait of a relative | comes with F4, and so does Linux's own family |
//! | 16, `exec` beside a kill | `execs.rs` |
//! | 20, a signal to a group beside a fork | comes with 2.7, and belongs into `forks.rs` |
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

/// Runs each with a lock for each gate, and with the one lock that the kernel has.
macro_rules! scenarios { ($($name:ident = $order:expr, $limit:expr;)*) => {
    /// One order of each.
    struct Holds<const ONE: bool>;
    impl<const ONE: bool> Holds<ONE> {
        $(fn $name() { whole($order) })*
    }
    mod many { carrick_model::scenarios! { $($name = super::Holds::<false>::$name, $limit;)* } }
    mod one { carrick_model::scenarios! { $($name = super::Holds::<true>::$name, $limit;)* } }
} }

mod execs;
mod family;
mod forks;
mod heap;
mod machine;
#[path = "../../../carrick-sync/src/model/platform.rs"]
#[expect(
    dead_code,
    unused_macros,
    unused_imports,
    reason = "`carrick-sync`'s own scenarios use more of it"
)]
mod platform;

/// Whoever is queued sees what was done before it.
fn queues() -> Ordering {
    Ordering::SeqCst
}
