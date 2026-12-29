use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "bytes_alone",
    &[Facts {
        due: Due::AlreadyIn(Slice(4)),
        after: After::ends(
            &[exits(1), exits(3)],
            "it exits with 1 if a fork fails, and with 3 if a child is ended or fails a pipe call",
        ),
        ..Facts::of(Case {
            args: &["1000 8"],
            ..Case::plain("bytes_alone")
        })
    }],
);
