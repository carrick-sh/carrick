//! The model `families` of `SLICE2.md` section 5: processes that fork, end and are ended, in every order.
//!
//! **It runs the kernel's own code,** from [`launch`](crate::Kernel::launch) to a thread's last act, with
//! `carrick-mem`'s own memory. Only the CPU, the scheduler and the personality are the model's: `machine.rs` and
//! `family.rs`. Each loom thread is a CPU. Memory's atomics aren't loom's, so it can't say anything about those.
//!
//! | Meeting | Where |
//! |---|---|
//! | 9, a fork beside a kill; 10, a fork beside its container's end | `forks.rs` |
//! | 14, an exit beside a fork, an exit or a wait of a relative | comes with F4, and so does Linux's own family |
//! | 16, `exec` beside a kill | comes with F5 |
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

mod family;
mod forks;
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
