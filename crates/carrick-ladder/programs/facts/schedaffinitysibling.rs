use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice4",
    "schedaffinitysibling",
    &[Facts {
        due: Due::Later {
            slice: Slice(4),
            until: Until::Slice(5),
            why: "it chooses the CPUs of another thread, which slice 5 brings",
        },
        may_miss: &[FUTEX],
        ..Facts::of(Case::plain("schedaffinitysibling"))
    }],
);
