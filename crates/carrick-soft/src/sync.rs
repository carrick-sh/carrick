//! What `everyone.rs` and `code.rs` are made of. `model.rs` has loom's in their place.
pub use std::sync::{
    Condvar, Mutex, MutexGuard,
    atomic::{AtomicU64, AtomicUsize, Ordering, fence},
};

/// So often a CPU looks before it sleeps. That is some microseconds, in which most of the others come out.
pub const LOOKS: usize = 200;
pub fn look_again() {
    std::hint::spin_loop()
}
