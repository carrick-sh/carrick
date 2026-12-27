use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "futex_pages",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            ..Facts::of(Case::plain("futex_pages"))
        },
        Facts {
            due: Due::Later {
                slice: Slice(4),
                until: Until::ItsCalls,
                why: "it needs a file that nobody else has. `ftruncate` and `/dev/shm` come with slice 6",
            },
            ..Facts::of(Case {
                name: "futex_pages-files",
                args: &["files"],
                ..Case::plain("futex_pages")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            ..Facts::of(Case {
                name: "futex_pages-shared",
                args: &["shared"],
                ..Case::plain("futex_pages")
            })
        },
    ],
);
