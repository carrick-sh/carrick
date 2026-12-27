use crate::facts::*;

pub const PROGRAM: Program = Program::ours_with_a_library(
    "std-slice4",
    "first_mutex",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            may_miss: &[FUTEX],
            ..Facts::of(Case::plain("first_mutex"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            // The other one comes to the same places, hundreds of times.
            stumbles: OF_THREADS,
            may_miss: &[FUTEX],
            ..Facts::of(Case {
                name: "first_mutex-briefly",
                args: &["briefly"],
                ..Case::plain("first_mutex")
            })
        },
    ],
);
