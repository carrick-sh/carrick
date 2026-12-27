use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice4",
    "futexdeadline",
    &[Facts {
        due: Due::AlreadyIn(Slice(4)),
        ..Facts::of(Case::plain("futexdeadline"))
    }],
);
