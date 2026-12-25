use crate::facts::*;

pub const PROGRAM: Program = Program::ours(
    "storm",
    &[
        Facts {
            otherwise_in_a_child: Some("only process 1 inherits orphans"),
            after: After::ends(
                &[exits(0), exits(1)],
                "whoever has lost a child or a call here may be a child itself, and then process 1 only counts or says so",
            ),
            ..Facts::of(Case {
                brings: &["storm"],
                ..Case::plain("storm")
            })
        },
        // Only children that end by themselves. Here these meet each other far more often than in the whole storm.
        Facts {
            otherwise_in_a_child: Some("only process 1 inherits orphans"),
            after: After::ends(
                &[exits(0), exits(1)],
                "whoever has lost a child or a call here may be a child itself, and then process 1 only counts or says so",
            ),
            ..Facts::of(Case {
                name: "storm-exit-orphan",
                args: &["exit", "orphan"],
                ..Case::plain("storm")
            })
        },
    ],
);
