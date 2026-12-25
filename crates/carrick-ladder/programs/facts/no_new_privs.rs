use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "no_new_privs",
    &[Facts::of(Case {
        brings: &["no_new_privs"],
        ..Case::plain("no_new_privs")
    })],
);
