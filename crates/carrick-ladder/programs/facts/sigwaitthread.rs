use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice5-signals2",
    "sigwaitthread",
    &[Facts {
        // missing rt_sigtimedwait via sigwait (5.4)
        due: Due::With(Slice(5)),
        after: After::ends(
            &[exits(0), exits(101), ABORTS],
            "without its child, threads or memory it panics or aborts, and else it prints what happened",
        ),
        may_miss: &[FUTEX, GETTID],
        ..Facts::of(Case::plain("sigwaitthread"))
    }],
);
