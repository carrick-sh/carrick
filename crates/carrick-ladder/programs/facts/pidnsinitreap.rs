use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice4",
    "pidnsinitreap",
    &[Facts {
        due: Due::AlreadyIn(Slice(4)),
        after: After::ends(
            &[exits(0), exits(101), ABORTS],
            "without its child it panics, and else it says what it has heard",
        ),
        container: Some(Container::Otherwise(
            "it asks whether it is process 1, and orphans come to it",
        )),
        ..Facts::of(Case::plain("pidnsinitreap"))
    }],
);
