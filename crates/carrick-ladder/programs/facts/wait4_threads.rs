use crate::facts::*;

// Its waiters get two milliseconds to fall asleep in `wait4`. Nothing here shows whether they were asleep when a child ended: if they come
// later, the case says the same. `/proc/<pid>/task/<tid>/syscall` shows it, and carrick has that with slice 5.
pub const PROGRAM: Program = Program::manual(
    "wait4_threads",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it only looks who hears of a child, and not how that has ended",
            ),
            ..Facts::of(Case::plain("wait4_threads"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how many children its threads have heard of, and goes on",
            ),
            ..Facts::of(Case {
                name: "wait4_threads-crowd",
                args: &["crowd"],
                ..Case::plain("wait4_threads")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it only looks who hears of a child, and not how that has ended",
            ),
            ..Facts::of(Case {
                name: "wait4_threads-whose",
                args: &["whose"],
                ..Case::plain("wait4_threads")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it only looks who hears of a child, and not how that has ended",
            ),
            ..Facts::of(Case {
                name: "wait4_threads-order",
                args: &["order"],
                ..Case::plain("wait4_threads")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it only looks who hears of a child, and not how that has ended",
            ),
            ..Facts::of(Case {
                name: "wait4_threads-sleeps",
                args: &["sleeps"],
                ..Case::plain("wait4_threads")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it only looks who hears of a child, and not how that has ended",
            ),
            ..Facts::of(Case {
                name: "wait4_threads-group",
                args: &["group"],
                ..Case::plain("wait4_threads")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            ..Facts::of(Case {
                name: "wait4_threads-older",
                args: &["older"],
                ..Case::plain("wait4_threads")
            })
        },
        Facts {
            due: Due::Later {
                slice: Slice(5),
                until: Until::AProgramNeedsIt,
                why: "it asks for `CLONE_PARENT` (#5694), and no C library starts a program with that",
            },
            after: After::ends(
                &[exits(0), exits(1)],
                "it only looks who hears of a child, and not how that has ended",
            ),
            ..Facts::of(Case {
                name: "wait4_threads-sibling",
                args: &["sibling"],
                ..Case::plain("wait4_threads")
            })
        },
    ],
);
