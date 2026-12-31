//! How guest code stops on purpose. Nothing else in the guest may panic.
//!
//! These take a bare text. In a crate that gives its reasons, only [`reason`](crate::reason) uses them.

/// A law of the kernel's own is broken, so nothing that it would do next can be trusted.
#[cold]
#[track_caller]
#[expect(clippy::panic, reason = "this is the one that all others call")]
pub const fn stop(law: &'static str) -> ! {
    // Not `{law}`, which a `const` can't do.
    panic!("{}", law)
}

/// Stops the kernel with `law` if `holds` is false.
#[inline]
#[track_caller]
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "whether the law holds is one bool, with nothing to change places with"
)]
pub const fn check(holds: bool, law: &'static str) {
    if !holds {
        stop(law);
    }
}

/// Stops the build with `law` if `holds` is false. Only for a `const`: the kernel never gets there, so it needs no reason.
#[track_caller]
#[expect(clippy::fn_params_excessive_bools, reason = "as above")]
pub const fn builds_if(holds: bool, law: &'static str) {
    check(holds, law);
}

/// Stops the build if something doesn't lie where whoever shares it looks for it: the other side of the
/// machine, a file's format, or the CPU.
#[track_caller]
#[expect(clippy::fn_params_excessive_bools, reason = "as above")]
pub const fn laid_out(holds: bool) {
    builds_if(holds, "this isn't the layout that we share");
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
