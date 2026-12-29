use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "bytes_alone",
    &[Facts {
        due: Due::AlreadyIn(Slice(4)),
        ..Facts::of(Case {
            args: &["1000 8"],
            ..Case::plain("bytes_alone")
        })
    }],
);
