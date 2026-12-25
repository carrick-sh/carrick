use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std",
    "pidnsroot",
    &[Facts {
        otherwise_in_a_child: Some("process 1 has no parent, and it asks for that"),
        ..Facts::of(Case::plain("pidnsroot"))
    }],
);
