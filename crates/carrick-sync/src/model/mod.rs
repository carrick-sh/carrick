//! The real wait code under loom. Each scenario runs in two modes. In `many`, each lock is a lock of its own. In `ships`,
//! the locks are as the kernel has them: an object has its own, and so has a node, and all others are one lock.
//! In `ships`, a hold orders at least as much as in `many`, and keeps at least as many out. So `many` has every order that
//! `ships` has, but for what comes from two levels being one lock.
//! `carrick-model` says what a limit is, and `src/mistakes.rs` which mistakes each must notice.
mod line;
mod locks;
mod objects;
mod platform;
mod rest;
mod rounds;
mod threads;
use crate as sync;
use std::sync::atomic::Ordering;

/// Whoever is queued sees what was done before it.
fn queues() -> Ordering {
    carrick_wire::order!(Ordering::SeqCst, QueueCarriesNothing)
}
/// The one lock is there before any CPU starts.
fn lock_comes_first() -> bool {
    !crate::wrong!(TheFirstCpuMakesTheLock)
}

/// Whoever pauses goes on only after a step of another CPU, as if it waited for that.
fn a_pause_wants_a_step() -> bool {
    crate::wrong!(APauseWantsAStep)
}

/// Whoever pauses goes on at once, and nobody else gets a turn for it.
fn a_pause_does_nothing() -> bool {
    crate::wrong!(APauseDoesNothing)
}

/// A test in each mode, for each scenario.
macro_rules! scenarios { ($($name:ident = $f:ident($($arg:expr),*), $limit:expr;)*) => {
    /// One order of each.
    struct Holds<const SHIPS: bool>;
    impl<const SHIPS: bool> Holds<SHIPS> {
        $(fn $name() { crate::model::platform::whole(|| $f::<SHIPS>($($arg),*)) })*
    }
    mod many { carrick_model::scenarios! { $($name = super::Holds::<false>::$name, $limit;)* } }
    mod ships { carrick_model::scenarios! { $($name = super::Holds::<true>::$name, $limit;)* } }
} }
use scenarios;

/// Scenarios that must stop the kernel, and with which words.
macro_rules! stops { ($($name:ident = $f:ident($($arg:expr),*), $why:expr;)*) => {
    /// One order of each.
    struct Stops<const SHIPS: bool>;
    impl<const SHIPS: bool> Stops<SHIPS> {
        $(fn $name() { crate::model::platform::whole(|| $f::<SHIPS>($($arg),*)) })*
    }
    mod stops {
        use super::Stops;
        mod many { carrick_model::stops! { $($name = super::Stops::<false>::$name, $why;)* } }
        mod ships { carrick_model::stops! { $($name = super::Stops::<true>::$name, $why;)* } }
    }
} }
use stops;
