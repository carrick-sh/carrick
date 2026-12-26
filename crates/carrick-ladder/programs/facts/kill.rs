use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "kill",
    &[
        Facts {
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how each child has ended, or what a call has answered, and goes on",
            ),
            ..Facts::of(Case::plain("kill"))
        },
        Facts {
            due: Due::With(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how each child has ended, and goes on",
            ),
            ..Facts::of(Case {
                name: "kill-default",
                args: &["default"],
                ..Case::plain("kill")
            })
        },
        Facts {
            due: Due::With(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each signal has answered and how each child has ended, and goes on",
            ),
            may_never_end: Some("a child waits for a word that the other one would have written"),
            ..Facts::of(Case {
                name: "kill-groups",
                args: &["groups"],
                ..Case::plain("kill")
            })
        },
        Facts {
            due: Due::With(Slice(5)),
            ..Facts::of(Case {
                name: "kill-stopped",
                args: &["stopped"],
                ..Case::plain("kill")
            })
        },
    ],
);
