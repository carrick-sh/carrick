use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "prlimit64",
    &[
        Facts {
            after: After::ends(
                &[exits(0), exits(1)],
                "it asks what `dup`, a child or a call for memory does, and that is one of the answers",
            ),
            ..Facts::of(Case::plain("prlimit64"))
        },
        Facts::of(Case {
            name: "prlimit64-each",
            args: &["each"],
            ..Case::plain("prlimit64")
        }),
        Facts {
            after: After::ends(
                &[exits(0), exits(1)],
                "it asks what `dup`, a child or a call for memory does, and that is one of the answers",
            ),
            ..Facts::of(Case {
                name: "prlimit64-memory",
                args: &["memory"],
                ..Case::plain("prlimit64")
            })
        },
        Facts {
            due: Due::Later {
                slice: Slice(4),
                until: Until::AProgramNeedsIt,
                why: "it asks for memory that grows down (`MAP_GROWSDOWN`)",
            },
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered, and ENOMEM is one of the answers",
            ),
            ..Facts::of(Case {
                name: "prlimit64-memory-more",
                args: &["memory-more"],
                ..Case::plain("prlimit64")
            })
        },
        Facts::of(Case {
            name: "prlimit64-others",
            args: &["others"],
            ..Case::plain("prlimit64")
        }),
    ],
);
