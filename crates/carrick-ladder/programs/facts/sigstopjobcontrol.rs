use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice5",
    "sigstopjobcontrol",
    &[Facts {
        due: Due::With(Slice(5)),
        after: After::ends(
            &[exits(0), exits(101), ABORTS],
            "without its child or memory it panics or aborts, and else it says whether the child stopped and resumed",
        ),
        may_miss: &[NANOSLEEP],
        ..Facts::of(Case::plain("sigstopjobcontrol"))
    }],
);
