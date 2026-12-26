use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice4",
    "reparenttoinit",
    &[Facts {
        due: Due::AlreadyIn(Slice(4)),
        after: After::ends(
            &[exits(0), exits(1), exits(101), ABORTS],
            "it panics if `fork` fails, or ends with 1 if `write` does",
        ),
        ..Facts::of(Case::plain("reparenttoinit"))
    }],
);
