use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "robust_killed",
    &[Facts {
        due: Due::AlreadyIn(Slice(4)),
        after: After::ends(
            OTHERS,
            "if a thread cannot be made or a call fails, it stops with 1",
        ),
        may_never_end: Some(
            "the survivor waits in futex(WAIT) for its child's 10 threads, so if the child is killed before setting FAILED the survivor waits for ever on Linux too",
        ),
        ..Facts::of(Case::plain("robust_killed"))
    }],
);
