use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice4",
    "pidnsinitreap",
    &[Facts {
        due: Due::AlreadyIn(Slice(4)),
        after: After::ends(
            &[exits(0), exits(101), ABORTS],
            "it panics if `fork` or `write` fails",
        ),
        ..Facts::of(Case::plain("pidnsinitreap"))
    }],
);
