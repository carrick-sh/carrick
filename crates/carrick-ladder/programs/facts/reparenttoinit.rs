use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice4",
    "reparenttoinit",
    &[Facts {
        due: Due::AlreadyIn(Slice(4)),
        after: After::ends(
            &[exits(0), exits(1), exits(101), ABORTS],
            "it panics without its child, gives up if it can't write to it, or says what it has heard",
        ),
        ..Facts::of(Case::plain("reparenttoinit"))
    }],
);
