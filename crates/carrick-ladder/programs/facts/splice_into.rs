use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "splice_into",
    &[
        Facts {
            due: Due::With(Slice(7)),
            container: Some(Container::Otherwise(
                "it opens a terminal, and there is no `/dev/ptmx` without a container",
            )),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered, and goes on",
            ),
            ..Facts::of(Case::plain("splice_into"))
        },
        Facts {
            due: Due::With(Slice(8)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered, and goes on",
            ),
            ..Facts::of(Case {
                name: "splice_into-sockets",
                args: &["sockets"],
                ..Case::plain("splice_into")
            })
        },
    ],
);
