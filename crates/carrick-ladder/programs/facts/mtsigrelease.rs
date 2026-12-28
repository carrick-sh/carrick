use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice5",
    "mtsigrelease",
    &[Facts {
        due: Due::With(Slice(5)),
        may_miss: &[GETTID, SCHED_YIELD, NANOSLEEP],
        ..Facts::of(Case::plain("mtsigrelease"))
    }],
);
