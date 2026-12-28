use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice5",
    "mtsigrelease",
    &[Facts {
        due: Due::With(Slice(5)),
        after: After::ends(
            &[exits(0), exits(101), ABORTS],
            "without its children, its threads or memory it panics or aborts, and else it says how many ended well",
        ),
        may_miss: &[GETTID, SCHED_YIELD, NANOSLEEP],
        ..Facts::of(Case::plain("mtsigrelease"))
    }],
);
