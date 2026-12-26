use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "advice",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(3)),
            ..Facts::of(Case::plain("advice"))
        },
        Facts {
            due: Due::Later {
                slice: Slice(3),
                until: Until::AProgramNeedsIt,
                why: "it asks for `WIPEONFORK`",
            },
            ..Facts::of(Case {
                name: "advice-children",
                args: &["children"],
                ..Case::plain("advice")
            })
        },
        Facts {
            due: Due::Later {
                slice: Slice(3),
                until: Until::AProgramNeedsIt,
                why: "advice that does nothing here doesn't cut a mapping either",
            },
            ..Facts::of(Case {
                name: "advice-cuts",
                args: &["cuts"],
                ..Case::plain("advice")
            })
        },
        Facts {
            due: Due::Later {
                slice: Slice(3),
                until: Until::Slice(4),
                why: "its data has to be a part of its file, and a launch brings the program as bytes. 3.6 maps it from an image",
            },
            ..Facts::of(Case {
                name: "advice-data",
                args: &["data"],
                ..Case::plain("advice")
            })
        },
        Facts {
            due: Due::Later {
                slice: Slice(3),
                until: Until::ItsCalls,
                why: "it calls `mlock`",
            },
            ..Facts::of(Case {
                name: "advice-rare",
                args: &["rare"],
                ..Case::plain("advice")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(3)),
            ..Facts::of(Case {
                name: "advice-stays",
                args: &["stays"],
                ..Case::plain("advice")
            })
        },
    ],
);
