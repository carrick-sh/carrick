use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "sigpipe",
    &[
        Facts {
            // Stays in slice 5: if the parent's `write` gets ENOMEM, the pipe never fills, the child spins on `ppoll`, and
            // `stumble.rs` only forgives a hang when a child lost something.
            due: Due::With(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered and how a child has ended, and goes on",
            ),
            may_never_end: Some(
                "it waits for two children to reach a barrier, and if the parent's `write` gets ENOMEM its child spins on `ppoll` while the parent waits for it",
            ),
            ..Facts::of(Case::plain("sigpipe"))
        },
        Facts {
            due: Due::With(Slice(5)),
            ..Facts::of(Case {
                name: "sigpipe-threads",
                args: &["threads"],
                ..Case::plain("sigpipe")
            })
        },
    ],
);
