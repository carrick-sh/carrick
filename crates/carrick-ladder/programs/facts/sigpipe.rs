use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "sigpipe",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            ..Facts::of(Case::plain("sigpipe"))
        },
        Facts {
            due: Due::With(Slice(5)),
            ..Facts::of(Case {
                name: "sigpipe-threads",
                args: &["threads"],
                ..Case::plain("sigpipe")
            })
        },
    ],
);
