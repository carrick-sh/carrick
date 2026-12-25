use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "forks_like_glibc",
    &[Facts {
        due: Due::With(Slice(3)),
        ..Facts::of(Case::plain("forks_like_glibc"))
    }],
);
