use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "robust_ends",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it prints a child's status and goes on, and stops with 1 if another child ends otherwise",
            ),
            may_never_end: Some(
                "the parent waits for a sleeper child that stumbled before reaching the futex",
            ),
            ..Facts::of(Case::plain("robust_ends"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it prints the status of a child whose list isn't there and goes on, and stops with 1 if another child ends otherwise",
            ),
            ..Facts::of(Case {
                name: "robust_ends-lists",
                args: &["lists"],
                ..Case::plain("robust_ends")
            })
        },
    ],
);
