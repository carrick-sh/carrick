use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice6-prep",
    "nativeprefixwrite",
    &[Facts {
        due: Due::AlreadyIn(Slice(6)),
        after: After::ends(
            &[exits(0), exits(1), exits(101), ABORTS],
            "without memory it exits 1, panics, or aborts, and else it prints what happened",
        ),
        may_miss: &[Miss {
            name: "setitimer",
            call: both(38, 103),
            why: "libc::alarm is a hang guard that never fires on a normal run",
        }],
        ..Facts::of(Case::plain("nativeprefixwrite"))
    }],
);
