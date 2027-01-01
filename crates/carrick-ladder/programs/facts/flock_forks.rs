use crate::facts::*;

const AFTER: Option<After> = After::ends(
    &[exits(0), exits(1)],
    "it says what a call has answered, and goes on",
);
pub const PROGRAM: Program = Program::manual(
    "flock_forks",
    &[Facts {
        due: Due::With(Slice(6)),
        after: AFTER,
        may_never_end: Some(
            "a thread sleeps for a lock until somebody lets go of it, and a child may not be there to do so",
        ),
        ..Facts::of(Case::plain("flock_forks"))
    }],
);
