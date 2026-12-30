use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice5-signals2",
    "signalcalls",
    &[Facts {
        // missing rt_sigtimedwait (5.4)
        due: Due::With(Slice(5)),
        after: After::ends(
            &[exits(0), exits(101), ABORTS],
            "without its child, threads or memory it panics or aborts, and else it prints what happened",
        ),
        ..Facts::of(Case::plain("signalcalls"))
    }],
);
