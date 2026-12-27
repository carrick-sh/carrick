use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "stops_and_conts",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        after: After::ends(
            &[exits(0), exits(1)],
            "it stops with 1 if clone or futex has no memory",
        ),
        ..Facts::of(Case::plain("stops_and_conts"))
    }],
);
