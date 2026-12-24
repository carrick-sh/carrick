//! The model `families` of `SLICE2.md` section 5: processes that fork, end and are ended, in every order.
//!
//! **It runs the kernel's own code,** from [`launch`](crate::Kernel::launch) to a thread's last act, with
//! `carrick-mem`'s own memory and Linux's own family. Only the CPU, the scheduler and what is around the family are the
//! model's: `machine.rs` and `family.rs`. Each loom thread is a CPU. Memory's atomics aren't loom's, so it can't say anything about those.
//!
//! | Meeting | Where |
//! |---|---|
//! | 9, a fork beside a kill; 10, a fork beside its container's end | `forks.rs` |
//! | 14, an exit beside a fork, an exit or a wait of a relative; 25, the same beside process 1's own end | `exits.rs` |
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

/// What `linux_family` takes from its own crate.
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
    pub(super) use {tests_beside, wrong};
}
use instead::{tests_beside, wrong};

mod exits;
mod family;
mod forks;
#[path = "../../../carrick-guest-linux/src/family.rs"]
mod linux_family;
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
