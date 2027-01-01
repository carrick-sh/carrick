use crate::facts::*;

const ITS_IMAGE: Option<Container> = Some(Container::WithARootToWrite(
    "it asks what becomes of the files of its image when it writes to them",
));
const AFTER: Option<After> = After::ends(
    &[exits(0), exits(1)],
    "it says what each call has answered, and goes on",
);
pub const PROGRAM: Program = Program::manual(
    "copyup",
    &[
        Facts {
            due: Due::With(Slice(6)),
            container: ITS_IMAGE,
            after: AFTER,
            ..Facts::of(Case::plain("copyup"))
        },
        Facts {
            due: Due::Later {
                slice: Slice(6),
                until: Until::AProgramNeedsIt,
                why: "a file of the image was open before somebody wrote to it, and is mapped only then. In Docker the mapping has the old \
                      bytes, while `read` gives the new ones. Carrick will show the new ones in both, on purpose: a file has one content, \
                      and only a mapping made before the write keeps the old pages",
            },
            container: ITS_IMAGE,
            after: AFTER,
            ..Facts::of(Case {
                name: "copyup-mapped-later",
                args: &["mapped-later"],
                ..Case::plain("copyup")
            })
        },
    ],
);
