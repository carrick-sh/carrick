use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "records_at_the_end",
    &[Facts {
        after: After::ends(
            &[exits(0), exits(1)],
            "it says what each call has answered, and stops if a map or child fails",
        ),
        otherwise_on_arm64: Some(
            "`waitid` writes nothing there if its record goes past the end, and says EFAULT. On x86-64 it writes the numbers that fit",
        ),
        ..Facts::of(Case::plain("records_at_the_end"))
    }],
);
