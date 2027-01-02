use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "tcp_to_many",
    &[Facts {
        due: Due::Later {
            slice: Slice(8),
            until: Until::AProgramNeedsIt,
            why: "no stream can come to such an address, so carrick gives nobody a port there (#5840)",
        },
        after: After::ends(
            &[exits(0), exits(1)],
            "it says what each call has answered, and goes on",
        ),
        ..Facts::of(Case::plain("tcp_to_many"))
    }],
);
