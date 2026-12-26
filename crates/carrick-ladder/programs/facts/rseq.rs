use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "rseq",
    &[
        Facts {
            due: Due::With(Slice(4)),
            ..Facts::of(Case::plain("rseq"))
        },
        Facts {
            due: Due::With(Slice(4)),
            ..Facts::of(Case {
                name: "rseq-sequence",
                args: &["sequence"],
                ..Case::plain("rseq")
            })
        },
        Facts {
            due: Due::With(Slice(5)),
            ..Facts::of(Case {
                name: "rseq-signal",
                args: &["signal"],
                ..Case::plain("rseq")
            })
        },
    ],
);
