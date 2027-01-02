use crate::facts::*;

const AFTER: Option<After> = After::ends(
    &[exits(0), exits(1)],
    "it says how its children have ended, and goes on. Without a page, a pipe or a child it gives up",
);
pub const PROGRAM: Program = Program::manual(
    "one_table",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(6)),
            after: AFTER,
            ..Facts::of(Case::plain("one_table"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(6)),
            after: AFTER,
            ..Facts::of(Case {
                name: "one_table-unshared",
                args: &["unshared"],
                ..Case::plain("one_table")
            })
        },
        Facts {
            due: Due::Later {
                slice: Slice(6),
                until: Until::AProgramNeedsIt,
                why: "it needs `/proc/PID/fd` and `/proc/PID/task/TID/fd`. The first one shows the table of the process's first thread, and nothing once that one has gone",
            },
            after: AFTER,
            ..Facts::of(Case {
                name: "one_table-shown",
                args: &["shown"],
                ..Case::plain("one_table")
            })
        },
    ],
);
