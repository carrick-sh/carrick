use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice5",
    "mtsigrelease",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        stumbles: Stumbles::AtNight("its children sleep for about a second in each run"),
        after: After::ends(
            &[exits(0), exits(101), ABORTS],
            "without its children, its threads or memory it panics or aborts, and else it says how many ended well",
        ),
        may_miss: &[SCHED_YIELD],
        ..Facts::of(Case::plain("mtsigrelease"))
    }],
);
