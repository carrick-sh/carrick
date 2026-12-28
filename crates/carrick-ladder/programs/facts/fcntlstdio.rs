use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std",
    "fcntlstdio",
    &[Facts {
        asks_at_its_start: Some("the flags of its three descriptors"),
        ..Facts::of(Case::plain("fcntlstdio"))
    }],
);
