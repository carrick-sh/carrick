use crate::facts::*;

// The old program also asked whether the status says that there is a core dump. That says how the machine is set up, by its `core_pattern`
// (core(5)), so no record of it holds on another one.
pub const PROGRAM: Program = Program::old(
    "std-slice6-files-6",
    "coredumpbit",
    &[Facts {
        due: Due::AlreadyIn(Slice(6)),
        after: After::ends(
            &[exits(0), exits(101), ABORTS],
            "without memory or a child it says so and ends, and else it prints what happened",
        ),
        ..Facts::of(Case::plain("coredumpbit"))
    }],
);
