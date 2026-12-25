use crate::facts::*;

pub const PROGRAM: Program = Program::ours(
    "subshell",
    &[Facts {
        otherwise_in_a_child: Some("only process 1 inherits orphans"),
        after: After::ends(
            &[exits(0), exits(1)],
            "whoever has lost a child or a call here may be a child itself, and then process 1 only counts or says so",
        ),
        ..Facts::of(Case::plain("subshell"))
    }],
);
