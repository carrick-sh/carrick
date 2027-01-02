use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "unix_ring",
    &[Facts {
        // Until then carrick refuses all of it, and slice 7 decides whether it clears rings away: `docs/design/NETWORK.md`, section 13.
        due: Due::With(Slice(7)),
        after: After::ends(
            &[exits(0), exits(1)],
            "it says what each call has answered, and goes on",
        ),
        ..Facts::of(Case::plain("unix_ring"))
    }],
);
