use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "wait4",
    &[
        Facts {
            after: After::ends(
                &[exits(0), exits(1)],
                "nobody asks how each of its many children has ended",
            ),
            ..Facts::of(Case::plain("wait4"))
        },
        Facts {
            after: After::ends(
                &[exits(0), exits(1)],
                "nobody asks how each of its many children has ended",
            ),
            ..Facts::of(Case {
                name: "wait4-after-exec",
                args: &["after-exec"],
                brings: &["wait4"],
                ..Case::plain("wait4")
            })
        },
        Facts {
            after: After::ends(
                &[exits(0), exits(1)],
                "nobody asks how each of its many children has ended",
            ),
            ..Facts::of(Case {
                name: "wait4-clones",
                args: &["clones"],
                ..Case::plain("wait4")
            })
        },
        Facts {
            after: After::ends(
                &[exits(0), exits(1)],
                "nobody asks how each of its many children has ended",
            ),
            ..Facts::of(Case {
                name: "wait4-clones-usr1",
                args: &["clones-usr1"],
                ..Case::plain("wait4")
            })
        },
        Facts {
            after: After::ends(
                &[exits(0), exits(1)],
                "nobody asks how each of its many children has ended",
            ),
            ..Facts::of(Case {
                name: "wait4-groups",
                args: &["groups"],
                ..Case::plain("wait4")
            })
        },
        Facts {
            after: After::ends(
                &[exits(0), exits(1)],
                "nobody asks how each of its many children has ended",
            ),
            ..Facts::of(Case {
                name: "wait4-ignored",
                args: &["ignored"],
                ..Case::plain("wait4")
            })
        },
        Facts {
            otherwise_in_a_child: Some(
                "it says that it has to be process 1, and does nothing else",
            ),
            after: After::ends(
                &[exits(0), exits(1)],
                "nobody asks how each of its many children has ended",
            ),
            ..Facts::of(Case {
                name: "wait4-last-signals",
                args: &["last-signals"],
                ..Case::plain("wait4")
            })
        },
        Facts {
            after: After::ends(
                &[exits(0), exits(1)],
                "nobody asks how each of its many children has ended",
            ),
            ..Facts::of(Case {
                name: "wait4-options",
                args: &["options"],
                ..Case::plain("wait4")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            unheard: Some(NotYetHeard {
                until: Slice(5),
                why: SIGNALS,
            }),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how each child has ended, and goes on",
            ),
            may_never_end: Some("a child's signals end one of its waits, and nothing else does"),
            ..Facts::of(Case {
                name: "wait4-signals",
                args: &["signals"],
                ..Case::plain("wait4")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "some of its waits have no place for the end of a child, or a bad one",
            ),
            ..Facts::of(Case {
                name: "wait4-usage",
                args: &["usage"],
                ..Case::plain("wait4")
            })
        },
    ],
);
