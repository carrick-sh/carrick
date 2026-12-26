use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "mremap",
    &[Facts {
        after: After::ends(
            &[exits(0), exits(1), faults(11)],
            "it says what each call has answered, and also writes to where `mremap` should have moved its page",
        ),
        ..Facts::of(Case::plain("mremap"))
    }],
);
