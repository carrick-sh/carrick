use crate::facts::*;

const RT_SIGRETURN: Miss = Miss {
    name: "rt_sigreturn",
    call: both(15, 139),
    why: "rt_sigreturn: a child of theirs has to end with a signal, and does so with another one",
};

pub const PROGRAM: Program = Program::old(
    "std-slice5-procs",
    "forkprotectexec",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        after: After::ends(
            &[exits(0), exits(101), ABORTS],
            "without its child or memory it panics or aborts, and else it prints what happened",
        ),
        may_miss: &[RT_SIGRETURN],
        ..Facts::of(Case::plain("forkprotectexec"))
    }],
);
