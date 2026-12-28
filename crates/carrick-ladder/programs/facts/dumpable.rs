use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "dumpable",
    &[Facts {
        after: After::ends(
            &[exits(0), exits(1)],
            "it says how each child has ended, and goes on",
        ),
        asks_at_its_start: Some("whether it may leave a core file"),
        ..Facts::of(Case {
            brings: &["dumpable"],
            ..Case::plain("dumpable")
        })
    }],
);
