use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "lent",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            stumbles: OF_THREADS,
            after: After::ends(
                &[exits(0), exits(1)],
                "it says who has gone on and how each child has ended, and goes on",
            ),
            ..Facts::of(Case::plain("lent"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            stumbles: OF_THREADS,
            ..Facts::of(Case {
                name: "lent-numbers",
                args: &["numbers"],
                ..Case::plain("lent")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            stumbles: OF_THREADS,
            otherwise_on_arm64: Some(
                "a thread pointer may be any number there, and on x86-64 it has to be an address that a program can have",
            ),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered and how each child has ended, and goes on",
            ),
            ..Facts::of(Case {
                name: "lent-register",
                args: &["register"],
                ..Case::plain("lent")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            stumbles: OF_THREADS,
            ..Facts::of(Case {
                name: "lent-wakes",
                args: &["wakes"],
                ..Case::plain("lent")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how each process has ended, and goes on",
            ),
            ..Facts::of(Case {
                name: "lent-stops",
                args: &["stops"],
                ..Case::plain("lent")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how each process has ended, and goes on",
            ),
            ..Facts::of(Case {
                name: "lent-stops-beside",
                args: &["stops-beside"],
                ..Case::plain("lent")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            stumbles: OF_THREADS,
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what is in the child's place, and a child that has lost something leaves a 0 there too",
            ),
            ..Facts::of(Case {
                name: "lent-zero",
                args: &["zero"],
                ..Case::plain("lent")
            })
        },
    ],
);
