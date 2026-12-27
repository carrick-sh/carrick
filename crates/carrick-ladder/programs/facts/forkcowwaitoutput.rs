use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice4",
    "forkcowwaitoutput",
    // It asks `wait4` for the usage, which is ENOSYS until #5316 brings that. All else in it says the same as on Linux already.
    // So #5316 switches it on.
    &[Facts {
        // It asks `wait4` what its child has used, and that comes in slice 5 (owner, 2026-12-27).
        due: Due::With(Slice(5)),
        may_miss: &[NANOSLEEP],
        ..Facts::of(Case::plain("forkcowwaitoutput"))
    }],
);
