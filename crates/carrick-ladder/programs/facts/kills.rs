use crate::facts::*;

pub const PROGRAM: Program = Program::ours(
    "kills",
    &[
        Facts {
            cpus: Cpus::Two(
                "one of its processes computes for ever. Without time slices, which come in slice 4, it would have the only CPU for itself",
            ),
            otherwise_in_a_child: Some(
                "a signal from inside its container ends any process but process 1",
            ),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how each child has ended, and goes on",
            ),
            ..Facts::of(Case::plain("kills"))
        },
        Facts {
            otherwise_in_a_child: Some(
                "a signal from inside its container ends any process but process 1",
            ),
            after: After::ends(
                &[exits(1), exits(5)],
                "it says how each child has ended, and goes on. With an argument the last thing is always 5",
            ),
            ..Facts::of(Case {
                name: "kills-abort",
                args: &["abort"],
                ..Case::plain("kills")
            })
        },
        Facts {
            after: After::ends(
                &[exits(1), faults(11)],
                "it says how its child has ended, and then does the same",
            ),
            ..Facts::of(Case {
                name: "kills-fault",
                args: &["fault"],
                ..Case::plain("kills")
            })
        },
        Facts {
            otherwise_in_a_child: Some(
                "a signal from inside its container ends any process but process 1",
            ),
            after: After::ends(
                &[exits(1), exits(5)],
                "it says how each child has ended, and goes on. With an argument the last thing is always 5",
            ),
            ..Facts::of(Case {
                name: "kills-sigpipe",
                args: &["sigpipe"],
                ..Case::plain("kills")
            })
        },
    ],
);
