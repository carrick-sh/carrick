use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice6-files-2",
    "futexpingpong",
    &[Facts {
        due: Due::With(Slice(6)),
        after: After::ends(
            &[exits(0), exits(101), ABORTS],
            "without memory or a child it says so and ends, and else it prints what happened",
        ),
        may_never_end: Some(
            "the parent and its child wake each other, and each waits as long as the other one takes",
        ),
        ..Facts::of(Case::plain("futexpingpong"))
    }],
);
