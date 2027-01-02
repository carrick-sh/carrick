use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "unix_pair_room",
    &[Facts {
        // How much fits is a choice of ours, and another one than Linux's: `docs/linux.md`. Slice 7 has the other kinds of Unix sockets, and decides again.
        due: Due::With(Slice(7)),
        after: After::ends(
            &[exits(0), exits(1)],
            "it says what each call has answered, and goes on",
        ),
        ..Facts::of(Case::plain("unix_pair_room"))
    }],
);
