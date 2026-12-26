use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice4",
    "clonefsumask",
    &[Facts {
        due: Due::AlreadyIn(Slice(4)),
        after: After::ends(
            &[exits(0), exits(101), ABORTS],
            "without its thread or its child it panics, and else it says what it has seen",
        ),
        may_miss: &[FUTEX, GETTID],
        ..Facts::of(Case::plain("clonefsumask"))
    }],
);
