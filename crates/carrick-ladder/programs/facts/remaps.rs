use crate::facts::*;

pub const PROGRAM: Program = Program::ours(
    "remaps",
    &[
        Facts {
            after: After::ends(
                &[exits(0), exits(1), faults(11)],
                "it says what each call has answered, and also writes to what `brk` should have given it",
            ),
            ..Facts::of(Case::plain("remaps"))
        },
        Facts {
            after: After::ends(&[exits(0), exits(1)], "it says what each call has answered"),
            ..Facts::of(Case {
                name: "remaps-limits",
                args: &["limits"],
                ..Case::plain("remaps")
            })
        },
        Facts {
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how each child has ended, or what a call has answered, and goes on",
            ),
            ..Facts::of(Case {
                name: "remaps-shared",
                args: &["shared"],
                ..Case::plain("remaps")
            })
        },
    ],
);
