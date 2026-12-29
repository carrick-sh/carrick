use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "sigpipe",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered and how a child has ended, and goes on",
            ),
            may_never_end: Some("it waits for two children to reach a barrier"),
            ..Facts::of(Case::plain("sigpipe"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            ..Facts::of(Case {
                name: "sigpipe-threads",
                args: &["threads"],
                ..Case::plain("sigpipe")
            })
        },
    ],
);
