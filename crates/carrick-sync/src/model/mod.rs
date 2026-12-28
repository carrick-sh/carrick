//! The real wait code under loom. Each scenario runs with a lock for each gate, and with one lock under
//! them all. `carrick-model` says what a limit is, and `src/mistakes.rs` which mistakes each must notice.
mod locks;
mod objects;
mod platform;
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

/// A test with many locks and one with one lock, for each scenario.
macro_rules! scenarios { ($($name:ident = $f:ident($($arg:expr),*), $limit:expr;)*) => {
    /// One order of each.
    struct Holds<const ONE: bool>;
    impl<const ONE: bool> Holds<ONE> {
        $(fn $name() { crate::model::platform::whole(|| $f::<ONE>($($arg),*)) })*
    }
    mod many { carrick_model::scenarios! { $($name = super::Holds::<false>::$name, $limit;)* } }
    mod one { carrick_model::scenarios! { $($name = super::Holds::<true>::$name, $limit;)* } }
} }
use scenarios;

/// Scenarios that must stop the kernel, and with which words.
macro_rules! stops { ($($name:ident = $f:ident($($arg:expr),*), $why:expr;)*) => {
    /// One order of each.
    struct Stops<const ONE: bool>;
    impl<const ONE: bool> Stops<ONE> {
        $(fn $name() { crate::model::platform::whole(|| $f::<ONE>($($arg),*)) })*
    }
    mod stops {
        use super::Stops;
        mod many { carrick_model::stops! { $($name = super::Stops::<false>::$name, $why;)* } }
        mod one { carrick_model::stops! { $($name = super::Stops::<true>::$name, $why;)* } }
    }
} }
use stops;
