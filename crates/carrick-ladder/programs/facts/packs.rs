use crate::facts::*;

pub const PROGRAM: Program = Program::ours(
    "packs",
    &[Facts {
        otherwise_in_a_child: Some("it says that it has to be process 1, and does nothing else"),
        after: After::ends(
            &[exits(0), exits(1)],
            "it says how each child has ended, and goes on",
        ),
        may_never_end: Some(
            "process 1 waits until a group has forked so many times, and then for each process that its signal has to end",
        ),
        may_miss: &[PRCTL],
        container: Some(Container::Never("it sends signals to everybody")),
        ..Facts::of(Case::plain("packs"))
    }],
);
