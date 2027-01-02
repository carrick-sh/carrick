use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "tcp_forgets",
    &[Facts {
        due: Due::Later {
            slice: Slice(8),
            until: Until::AProgramNeedsIt,
            why: "a stream can't forget its peer, and no program that we know asks for that (#5840)",
        },
        after: After::ends(
            &[exits(0), exits(1)],
            "it says what each call has answered, and goes on",
        ),
        ..Facts::of(Case::plain("tcp_forgets"))
    }],
);
