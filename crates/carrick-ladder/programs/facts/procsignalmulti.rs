use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice5",
    "procsignalmulti",
    &[Facts {
        due: Due::With(Slice(5)),
        may_miss: &[FUTEX, SCHED_YIELD],
        unheard: Some(NotYetHeard {
            until: Slice(5),
            why: SIGNALS,
        }),
        ..Facts::of(Case::plain("procsignalmulti"))
    }],
);
