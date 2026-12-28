use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice4",
    "waitidcputime",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        after: After::ends(
            &[exits(0), exits(101), ABORTS],
            "without a child it panics, and else it says whether each has ended well",
        ),
        ..Facts::of(Case::plain("waitidcputime"))
    }],
);
