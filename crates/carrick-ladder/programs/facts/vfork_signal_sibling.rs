use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "vfork_signal_sibling",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        after: After::ends(
            &[exits(0), exits(1)],
            "it stops with 1 if clone, pipe2 or futex has no memory",
        ),
        ..Facts::of(Case::plain("vfork_signal_sibling"))
    }],
);
