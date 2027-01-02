use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice6-files-4",
    "hostreadunmap",
    &[Facts {
        due: Due::AlreadyIn(Slice(6)),
        after: After::ends(
            &[exits(0), exits(101), ABORTS],
            "without memory, a child or a thread it says so and ends, and else it prints what happened",
        ),
        may_never_end: Some("its threads wait for each other, and one of them may not exist"),
        may_miss: &[FUTEX, GETTID],
        ..Facts::of(Case::plain("hostreadunmap"))
    }],
);
