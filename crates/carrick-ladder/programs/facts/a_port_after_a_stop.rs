use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "a_port_after_a_stop",
    &[Facts {
        due: Due::AlreadyIn(Slice(8)),
        after: After::ends(
            &[exits(0), exits(1)],
            "it says what each call has answered, and goes on",
        ),
        ..Facts::of(Case::plain("a_port_after_a_stop"))
    }],
);
