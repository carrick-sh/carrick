//! How guest code stops on purpose. Nothing else in the guest may panic.

/// A law of the kernel's own is broken, so nothing that it would do next can be trusted.
#[cold]
#[track_caller]
#[expect(clippy::panic, reason = "the one place that stops the kernel")]
pub fn stop(law: &'static str) -> ! {
    panic!("{law}")
}
#[inline]
#[track_caller]
#[expect(clippy::fn_params_excessive_bools, reason = "the answer is all that a check is about")]
pub fn check(holds: bool, law: &'static str) {
    if !holds {
        stop(law)
    }
}
#[inline]
#[track_caller]
pub fn must<T>(there: Option<T>, law: &'static str) -> T {
    match there {
        Some(v) => v,
        None => stop(law),
    }
}
