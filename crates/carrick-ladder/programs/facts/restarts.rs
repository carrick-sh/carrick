use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "restarts",
    &[Facts {
        due: Due::AlreadyIn(Slice(4)),
        cpus: Cpus::Two("a thread that is sent back goes to the other one"),
        ..Facts::of(Case::plain("restarts"))
    }],
);
