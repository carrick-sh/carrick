use crate::facts::*;

const PAUSE: Miss = Miss {
    name: "pause",
    call: Number {
        x86_64: Some(34),
        aarch64: None,
    },
    why: "pause: the program then asks again and again until its signal comes",
};

pub const PROGRAM: Program = Program::old(
    "std-slice5-signals2",
    "sigwaitmatrix",
    &[Facts {
        // missing rt_sigtimedwait (5.4)
        due: Due::With(Slice(5)),
        after: After::ends(
            &[exits(0), exits(101), ABORTS],
            "without its child, threads or memory it panics or aborts, and else it prints what happened",
        ),
        may_miss: &[PAUSE],
        ..Facts::of(Case::plain("sigwaitmatrix"))
    }],
);
