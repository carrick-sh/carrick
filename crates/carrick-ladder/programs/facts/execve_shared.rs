use crate::facts::*;

const AFTER: Option<After> = After::ends(
    &[exits(0), exits(1)],
    "it says how its children have ended, and goes on. Without a page, a pipe or a child it gives up",
);
pub const PROGRAM: Program = Program::manual(
    "execve_shared",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            after: AFTER,
            ..Facts::of(Case::plain("execve_shared"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            after: AFTER,
            ..Facts::of(Case {
                name: "execve_shared-lent",
                args: &["lent"],
                ..Case::plain("execve_shared")
            })
        },
        Facts {
            due: Due::Later {
                slice: Slice(4),
                until: Until::AProgramNeedsIt,
                why: "the signal at a parent's end comes with the process's end, and not with the thread's: `docs/linux.md`, #5225",
            },
            ..Facts::of(Case {
                name: "execve_shared-parents",
                args: &["parents"],
                ..Case::plain("execve_shared")
            })
        },
    ],
);
