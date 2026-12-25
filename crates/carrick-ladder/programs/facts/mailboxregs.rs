use crate::facts::*;

pub const PROGRAM: Program = Program {
    only_on_arm64: Some("it asks about registers that no other CPU has"),
    ..Program::old(
        "std",
        "mailboxregs",
        &[Facts {
            otherwise_in_a_child: Some("process 1 has no parent, and it asks for that"),
            ..Facts::of(Case::plain("mailboxregs"))
        }],
    )
};
