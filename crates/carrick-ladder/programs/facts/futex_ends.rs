use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "futex_ends",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            after: After::ends(
                &[exits(0), exits(1)],
                "the parent goes on after a child's clone fails and exits 0, or fails `must()` with 1",
            ),
            may_never_end: Some(
                "the parent waits for a child or thread that stumbled before reaching the futex or pipe",
            ),
            ..Facts::of(Case::plain("futex_ends"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            ..Facts::of(Case {
                name: "futex_ends-stopped",
                args: &["stopped"],
                ..Case::plain("futex_ends")
            })
        },
    ],
);
