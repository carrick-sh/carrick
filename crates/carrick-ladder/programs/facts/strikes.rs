use crate::facts::*;

pub const PROGRAM: Program = Program::ours(
    "strikes",
    &[Facts {
        cpus: Cpus::Two(
            "one of its processes computes for ever. Without time slices, which come in slice 4, it would have the only CPU for itself",
        ),
        otherwise_in_a_child: Some("it says that it has to be process 1, and does nothing else"),
        after: After::ends(
            &[exits(0), exits(1)],
            "it says how each child has ended, and goes on",
        ),
        may_miss: &[PRCTL],
        container: Some(Container::Never("it sends signals to everybody")),
        ..Facts::of(Case::plain("strikes"))
    }],
);
