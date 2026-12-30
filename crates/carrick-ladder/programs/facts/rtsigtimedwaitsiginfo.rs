use crate::facts::*;

const GETUID: Miss = Miss {
    name: "getuid",
    call: both(102, 174),
    why: "getuid: the C library puts it into the signal, and nobody looks at it there",
};

pub const PROGRAM: Program = Program::old(
    "std-slice5-signals2",
    "rtsigtimedwaitsiginfo",
    &[Facts {
        // missing rt_sigtimedwait (5.4)
        due: Due::With(Slice(5)),
        after: After::ends(
            &[exits(0), exits(101), ABORTS],
            "without its child, threads or memory it panics or aborts, and else it prints what happened",
        ),
        may_miss: &[GETUID],
        ..Facts::of(Case::plain("rtsigtimedwaitsiginfo"))
    }],
);
