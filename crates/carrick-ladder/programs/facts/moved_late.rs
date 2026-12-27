use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "moved_late",
    &[Facts {
        // Different on purpose: docs/linux.md. `a_child_that_has_ended_comes_into_a_group` holds what happens here.
        due: Due::Later {
            slice: Slice(5),
            until: Until::AProgramNeedsIt,
            why: "a sleeper wakes here if a child that has ended comes into its group. No wait sleeps beside what it waits for",
        },
        after: After::ends(
            &[exits(0), exits(1)],
            "it only looks whether a child has ended, and not how",
        ),
        ..Facts::of(Case::plain("moved_late"))
    }],
);
