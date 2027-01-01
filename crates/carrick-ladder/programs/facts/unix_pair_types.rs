use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "unix_pair_types",
    &[Facts {
        due: Due::With(Slice(7)),
        after: After::ends(
            &[exits(0), exits(1)],
            "it says what each call has answered, and goes on",
        ),
        ..Facts::of(Case::plain("unix_pair_types"))
    }],
);
