use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice4",
    "pidnsorphanreap",
    &[Facts {
        due: Due::AlreadyIn(Slice(4)),
        after: After::ends(&[exits(0), exits(101), ABORTS], "it panics if `fork` fails"),
        may_miss: &[NANOSLEEP],
        container: Some(Container::Otherwise(
            "orphans come to it only if it is process 1",
        )),
        ..Facts::of(Case::plain("pidnsorphanreap"))
    }],
);
