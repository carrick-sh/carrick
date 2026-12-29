use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice5-faults",
    "mprotectexec",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        after: After::ends(
            &[exits(0), exits(101), ABORTS],
            "without its children or memory it panics or aborts, and else it says what each child did",
        ),
        ..Facts::of(Case::plain("mprotectexec"))
    }],
);
