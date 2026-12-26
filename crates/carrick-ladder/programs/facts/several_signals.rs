use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "several_signals",
    &[
        Facts {
            due: Due::With(Slice(5)),
            ..Facts::of(Case::plain("several_signals"))
        },
        Facts {
            due: Due::With(Slice(5)),
            ..Facts::of(Case {
                name: "several_signals-threads",
                args: &["threads"],
                ..Case::plain("several_signals")
            })
        },
    ],
);
