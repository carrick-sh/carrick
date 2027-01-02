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
                until: Until::Slice(6),
                why: "it needs a file without a name, and two mappings through which one may write to it",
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
