use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice4",
    "schedaffinitythreads",
    &[Facts {
        due: Due::Later {
            slice: Slice(4),
            until: Until::Slice(5),
            why: "it chooses the CPUs of another thread, which slice 5 brings",
        },
        cpus: Cpus::Two(
            "both threads would have the same mask, so with one CPU it ends with an error, on Linux too",
        ),
        may_miss: &[FUTEX, GETTID],
        ..Facts::of(Case::plain("schedaffinitythreads"))
    }],
);
