//! Why the kernel stops, and why nobody ever sees it.
//!
//! **Every stop says why no program gets there.** It takes a [`Reason`], and there are two ways to make one:
//!
//! - [`because`], where the lines above hold it. The reason is short, and stands at the place itself.
//! - [`law`], where another part of the kernel holds it. A law is a `const` beside the code that keeps it, and names the planted mistake
//!   or the test that shows it. Every place that relies on it names the law.
//!
//! If neither is true, a program may get there. Then it's no stop but an error.
//!
//! What the compiler can check needs no reason: [`builds_if`](crate::builds_if).
//!
//! Only the first sentence is in the kernel. The rest is for whoever reads the source, and `carrick-ladder/tests/reasons.rs` prints all of
//! it. That test also looks after the rules above, in each crate that says `gives_reasons = true` in its `Cargo.toml`. The other crates
//! still use the functions of the same names in [`carrick_wire`](crate), which take a bare text.

/// What the kernel says when it stops there.
#[derive(Clone, Copy, Debug)]
pub struct Reason(&'static str);

/// `says` is what would be broken, and `why` is how the lines above keep it from that.
#[inline]
pub const fn because(says: &'static str, _why: &'static str) -> Reason {
    Reason(says)
}
/// `says` is what would be broken, and `why` is who keeps it from that. `shown_by` is the planted mistake that breaks it, as
/// `crate_name::Name`, and one of its tests hears `says`. Or it's a test, as `package test::path`.
#[inline]
pub const fn law(says: &'static str, _why: &'static str, _shown_by: &'static str) -> Reason {
    Reason(says)
}

/// Stops the kernel.
#[inline]
#[track_caller]
pub const fn stop(why: Reason) -> ! {
    crate::stop(why.0)
}
/// Stops the kernel if `holds` is false.
#[inline]
#[track_caller]
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "whether the law holds is one bool, with nothing to change places with"
)]
pub const fn check(holds: bool, why: Reason) {
    if !holds {
        stop(why)
    }
}
/// Unwraps `there`, or stops the kernel.
#[inline]
#[track_caller]
pub fn must<T>(there: Option<T>, why: Reason) -> T {
    match there {
        Some(it) => it,
        None => stop(why),
    }
}
