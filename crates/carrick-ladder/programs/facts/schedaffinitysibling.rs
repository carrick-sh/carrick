use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice4",
    "schedaffinitysibling",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        cpus: Cpus::Two("it takes one away from its sibling, which has two"),
        may_miss: &[FUTEX],
        ..Facts::of(Case::plain("schedaffinitysibling"))
    }],
);
