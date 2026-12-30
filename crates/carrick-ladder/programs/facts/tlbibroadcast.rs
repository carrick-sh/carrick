use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice5-procs",
    "tlbibroadcast",
    &[Facts {
        // missing SIGSEGV handler on mprotect/munmap fault (5.2)
        due: Due::With(Slice(5)),
        after: After::ends(
            &[exits(0), exits(101), ABORTS],
            "without its child or memory it panics or aborts, and else it prints what happened",
        ),
        may_miss: &[FUTEX, GETTID, SCHED_YIELD],
        ..Facts::of(Case::plain("tlbibroadcast"))
    }],
);
