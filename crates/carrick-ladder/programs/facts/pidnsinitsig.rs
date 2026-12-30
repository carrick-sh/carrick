use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice5-signals",
    "pidnsinitsig",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        after: After::ends(
            &[exits(0), exits(101), ABORTS],
            "without its child or memory it panics or aborts, and else it prints what happened",
        ),
        container: Some(Container::Otherwise(
            "without a container it is not process 1, so it prints we_are_init=false",
        )),
        ..Facts::of(Case::plain("pidnsinitsig"))
    }],
);
