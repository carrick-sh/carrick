use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice5-waits",
    "ppollunblock",
    &[Facts {
        // missing ppoll with timeout and sigmask (5.6)
        due: Due::With(Slice(5)),
        after: After::ends(
            &[exits(0), exits(101), ABORTS],
            "without its child or memory it panics or aborts, and else it prints what happened",
        ),
        ..Facts::of(Case::plain("ppollunblock"))
    }],
);
