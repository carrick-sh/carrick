use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "rseq",
    &[
        Facts {
            due: Due::With(Slice(4)),
            cpus: Cpus::Two("it goes from one to the other"),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what the call has said, and goes on",
            ),
            ..Facts::of(Case::plain("rseq"))
        },
        Facts {
            due: Due::With(Slice(4)),
            cpus: Cpus::Two("somebody moves it from one to the other"),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how each child has ended, and goes on",
            ),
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
