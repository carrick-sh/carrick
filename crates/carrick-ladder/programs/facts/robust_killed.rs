use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "robust_killed",
    &[Facts {
        due: Due::AlreadyIn(Slice(4)),
        after: After::ends(
            OTHERS,
            "if a thread cannot be made or a call fails, it stops with 1",
        ),
        ..Facts::of(Case::plain("robust_killed"))
    }],
);
