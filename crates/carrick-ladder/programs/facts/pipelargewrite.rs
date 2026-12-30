use crate::facts::*;

const MREMAP: Miss = Miss {
    name: "mremap",
    call: both(25, 216),
    why: "mremap: the C library then copies its heap",
};

pub const PROGRAM: Program = Program::old(
    "std-slice5-waits",
    "pipelargewrite",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        after: After::ends(
            &[exits(0), exits(101), ABORTS],
            "without its child or memory it panics or aborts, and else it prints what happened",
        ),
        may_never_end: Some("it polls a pipe without a time for what another thread writes"),
        may_miss: &[FUTEX, GETTID, MREMAP],
        ..Facts::of(Case::plain("pipelargewrite"))
    }],
);
