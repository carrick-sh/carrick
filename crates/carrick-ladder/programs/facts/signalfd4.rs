use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "signalfd4",
    &[
        Facts {
            due: Due::With(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered, and goes on",
            ),
            ..Facts::of(Case::plain("signalfd4"))
        },
        Facts {
            due: Due::With(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered, and goes on",
            ),
            ..Facts::of(Case {
                name: "signalfd4-others",
                args: &["others"],
                ..Case::plain("signalfd4")
            })
        },
        Facts {
            due: Due::With(Slice(5)),
            may_never_end: Some("it reads a signal that a child would have sent"),
            ..Facts::of(Case {
                name: "signalfd4-read",
                args: &["read"],
                ..Case::plain("signalfd4")
            })
        },
    ],
);
