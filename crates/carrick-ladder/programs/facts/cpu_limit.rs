use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "cpu_limit",
    &[
        Facts {
            due: Due::With(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how each child has ended, and goes on",
            ),
            ..Facts::of(Case::plain("cpu_limit"))
        },
        Facts {
            due: Due::With(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what a call has answered, or how a child has ended, and goes on",
            ),
            ..Facts::of(Case {
                name: "cpu_limit-keeps",
                args: &["keeps"],
                ..Case::plain("cpu_limit")
            })
        },
        Facts {
            due: Due::With(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what a call has answered, or how a child has ended, and goes on",
            ),
            ..Facts::of(Case {
                name: "cpu_limit-threads",
                args: &["threads"],
                ..Case::plain("cpu_limit")
            })
        },
    ],
);
