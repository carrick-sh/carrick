use crate::facts::*;

/// `against-docker` judges it with the limit of all others, twice Docker's time. And way A (#5236), in which a CPU may put off a wake, may
/// make none of its rows more than 10% slower than `main` was before it, on the same machine. Both were written down on 2026-12-27, before
/// anybody had measured it.
pub const PROGRAM: Program = Program::manual(
    "phases",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            ..Facts::of(Case {
                args: &["100 20"],
                ..Case::plain("phases")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            ..Facts::of(Case {
                name: "phases-change",
                args: &["20 20 after-two-short"],
                ..Case::plain("phases")
            })
        },
    ],
);
