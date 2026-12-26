use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "sigpipe",
    &[
        Facts {
            due: Due::With(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered and how each child has ended, and goes on",
            ),
            may_never_end: Some("somebody waits for what a lost child would have done"),
            ..Facts::of(Case::plain("sigpipe"))
        },
        Facts {
            due: Due::With(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what a call has answered, and goes on",
            ),
            ..Facts::of(Case {
                name: "sigpipe-threads",
                args: &["threads"],
                ..Case::plain("sigpipe")
            })
        },
    ],
);
