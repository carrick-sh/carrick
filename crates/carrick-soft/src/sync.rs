//! What `everyone.rs` is made of. `model.rs` has loom's in their place.
pub use std::sync::{
    Condvar, Mutex,
    atomic::{AtomicU64, AtomicUsize, Ordering, fence},
};

/// So often a CPU looks before it sleeps. That is some microseconds, in which most of the others come out.
pub const LOOKS: usize = 200;
pub fn look_again() {
    std::hint::spin_loop()
}

/// Trial.
pub fn looks() -> usize {
    static N: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *N.get_or_init(|| std::env::var("TRIAL_LOOKS").ok().and_then(|n| n.parse().ok()).unwrap_or(LOOKS))
}
pub static WAITS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
pub static SLEEPS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
pub fn said() -> String {
    format!("waits {} sleeps {}", WAITS.load(Ordering::Relaxed), SLEEPS.load(Ordering::Relaxed))
}
