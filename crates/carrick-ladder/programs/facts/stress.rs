use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "stress",
    &[Facts {
        due: Due::With(Slice(5)),
        ..Facts::of(Case {
            args: &["1", "20", "8"],
            brings: &["stress"],
            ..Case::plain("stress")
        })
    }],
);
