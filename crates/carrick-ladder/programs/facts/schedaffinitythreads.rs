use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice4",
    "schedaffinitythreads",
    // To choose the CPUs of another thread comes in slice 5 (owner, 2026-12-27).
    &[Facts {
        due: Due::With(Slice(5)),
        cpus: Cpus::Two(
            "both threads would have the same mask, so with one CPU it ends with an error, on Linux too",
        ),
        may_miss: &[FUTEX, GETTID],
        ..Facts::of(Case::plain("schedaffinitythreads"))
    }],
);
