use crate::facts::*;

pub const PROGRAM: Program = Program::ours(
    "ends",
    &[
        Facts {
            after: After::ends(
                &[exits(0), exits(1)],
                "it counts the children that have ended as they should",
            ),
            ..Facts::of(Case {
                name: "ends-exec",
                args: &["exec", "2000"],
                brings: &["ends"],
                ..Case::plain("ends")
            })
        },
        Facts {
            after: After::ends(
                &[exits(0), exits(1)],
                "it counts the children that have ended as they should",
            ),
            ..Facts::of(Case {
                name: "ends-exit",
                args: &["exit", "2000"],
                ..Case::plain("ends")
            })
        },
        Facts {
            after: After::ends(
                &[exits(0), exits(1)],
                "it counts the children that have ended as they should",
            ),
            ..Facts::of(Case {
                name: "ends-kill",
                args: &["kill", "2000"],
                ..Case::plain("ends")
            })
        },
        Facts {
            otherwise_in_a_child: Some("only process 1 inherits orphans"),
            after: After::ends(
                &[exits(0), exits(1)],
                "it counts the children that have ended as they should",
            ),
            ..Facts::of(Case {
                name: "ends-orphan",
                args: &["orphan", "2000"],
                ..Case::plain("ends")
            })
        },
    ],
);
