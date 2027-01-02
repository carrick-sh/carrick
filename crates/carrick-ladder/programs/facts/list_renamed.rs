use crate::facts::*;

const AFTER: Option<After> = After::ends(
    &[exits(0), exits(1)],
    "it says what a call has answered, and goes on",
);
pub const PROGRAM: Program = Program::manual(
    "list_renamed",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(6)),
            after: AFTER,

            ..Facts::of(Case::plain("list_renamed"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(6)),
            after: AFTER,
            container: Some(Container::WithARootToWrite(
                "it asks the same of a folder on its root",
            )),
            ..Facts::of(Case {
                name: "list_renamed-root",
                args: &["root"],
                ..Case::plain("list_renamed")
            })
        },
        Facts {
            due: Due::Later {
                slice: Slice(6),
                until: Until::AProgramNeedsIt,
                why: "what a list shows of a name that changes meanwhile is up to each file system: readdir(3). A tmpfs never shows such a file, and a disk may show it twice. Nobody can rely on either",
            },
            after: AFTER,

            ..Facts::of(Case {
                name: "list_renamed-what",
                args: &["what"],
                ..Case::plain("list_renamed")
            })
        },
        Facts {
            due: Due::Later {
                slice: Slice(6),
                until: Until::AProgramNeedsIt,
                why: "a list on a tmpfs shows some files twice if another file takes the place of the one that comes next. Carrick shows each of them once, on \
                      purpose: nobody can want the other",
            },
            after: AFTER,
            ..Facts::of(Case {
                name: "list_renamed-next",
                args: &["next"],
                ..Case::plain("list_renamed")
            })
        },
    ],
);
