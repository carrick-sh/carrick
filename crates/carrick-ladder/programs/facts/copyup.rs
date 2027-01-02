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
        Facts {
            due: Due::AlreadyIn(Slice(6)),
            container: ITS_IMAGE,
            after: AFTER,
            ..Facts::of(Case {
                name: "copyup-opened",
                args: &["opened"],
                files: Files::Of(Image::Small),
                ..Case::plain("copyup")
            })
        },
        Facts {
            due: Due::With(Slice(6)),
            container: ITS_IMAGE,
            after: AFTER,
            ..Facts::of(Case {
                name: "copyup-changed",
                args: &["changed"],
                ..Case::plain("copyup")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(6)),
            container: ITS_IMAGE,
            after: AFTER,
            ..Facts::of(Case {
                name: "copyup-emptied",
                args: &["emptied"],
                files: Files::Of(Image::Small),
                ..Case::plain("copyup")
            })
        },
        Facts {
            due: Due::With(Slice(6)),
            container: ITS_IMAGE,
            after: AFTER,
            ..Facts::of(Case {
                name: "copyup-maps",
                args: &["maps"],
                ..Case::plain("copyup")
            })
        },
        Facts {
            due: Due::Later {
                slice: Slice(6),
                until: Until::AProgramNeedsIt,
                why: "a program has a limit for the length of a file, and opens a longer one of its image for writing. In Docker the copy counts as \
                      written by that program, so it gets SIGXFSZ and EFBIG. Carrick will just open it, on purpose: the program has written nothing, \
                      and on any other file system nothing of the kind happens",
            },
            container: ITS_IMAGE,
            after: AFTER,
            ..Facts::of(Case {
                name: "copyup-limited",
                args: &["limited"],
                ..Case::plain("copyup")
            })
        },
        Facts {
            due: Due::Later {
                slice: Slice(6),
                until: Until::AProgramNeedsIt,
                why: "a file of the image is open for reading and loses its name. In Docker fstat(2) still says that it has one, and nobody can open it \
                      for writing any more (EEXIST). Carrick will say that it has none, and open it, on purpose: so it is with every other file",
            },
            container: ITS_IMAGE,
            after: AFTER,
            ..Facts::of(Case {
                name: "copyup-nameless",
                args: &["nameless"],
                ..Case::plain("copyup")
            })
        },
    ],
);
