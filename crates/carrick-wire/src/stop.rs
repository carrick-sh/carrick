//! How guest code stops on purpose. Nothing else in the guest may panic.

/// A law of the kernel's own is broken, so nothing that it would do next can be trusted.
#[cold]
#[track_caller]
pub fn stop(law: &'static str) -> ! {
    panic!("{law}")
}

/// Stops the kernel with `law` if `holds` is false.
#[inline]
#[track_caller]
pub fn check(holds: bool, law: &'static str) {
    if !holds {
        stop(law);
    }
}

/// Unwraps `there`, or stops the kernel with `law`.
#[inline]
#[track_caller]
pub fn must<T>(there: Option<T>, law: &'static str) -> T {
    match there {
        Some(v) => v,
        None => stop(law),
    }
}
