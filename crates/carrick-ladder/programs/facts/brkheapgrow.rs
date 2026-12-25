use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std",
    "brkheapgrow",
    &[Facts {
        after: After::ends(
            &[exits(0), exits(1), faults(11)],
            "it says what each call has answered, and also writes to what `brk` should have given it",
        ),
        ..Facts::of(Case::plain("brkheapgrow"))
    }],
);
