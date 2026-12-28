use crate::facts::*;

pub const PROGRAM: Program = Program::ours(
    "signals",
    &[Facts {
        otherwise_in_a_child: Some(
            "a signal from inside its container ends any process but process 1",
        ),
        container: Some(Container::Never("it sends signals to number 1")),
        after: After::ends(
            &[exits(0), exits(1)],
            "it says how each child has ended, and goes on",
        ),
        may_miss: &[PRCTL],
        ..Facts::of(Case::plain("signals"))
    }],
);
