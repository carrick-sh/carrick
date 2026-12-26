use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "advice",
    &[
        Facts {
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered, and goes on. Without a child or a mapping it gives up",
            ),
            ..Facts::of(Case::plain("advice"))
        },
        Facts {
            due: Due::Later {
                slice: Slice(4),
                until: Until::AProgramNeedsIt,
                why: "it asks for `WIPEONFORK`",
            },
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered, and goes on. Without a child or a mapping it gives up",
            ),
            ..Facts::of(Case {
                name: "advice-children",
                args: &["children"],
                ..Case::plain("advice")
            })
        },
        Facts {
            due: Due::Later {
                slice: Slice(4),
                until: Until::AProgramNeedsIt,
                why: "advice that does nothing here doesn't cut a mapping either",
            },
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered, and goes on. Without a child or a mapping it gives up",
            ),
            ..Facts::of(Case {
                name: "advice-cuts",
                args: &["cuts"],
                ..Case::plain("advice")
            })
        },
        Facts {
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered, and goes on. Without a child or a mapping it gives up",
            ),
            ..Facts::of(Case {
                name: "advice-data",
                args: &["data"],
                ..Case::plain("advice")
            })
        },
        Facts {
            due: Due::Later {
                slice: Slice(4),
                until: Until::ItsCalls,
                why: "it calls `mlock`",
            },
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered, and goes on. Without a child or a mapping it gives up",
            ),
            ..Facts::of(Case {
                name: "advice-rare",
                args: &["rare"],
                ..Case::plain("advice")
            })
        },
        Facts {
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered, and goes on. Without a child or a mapping it gives up",
            ),
            ..Facts::of(Case {
                name: "advice-stays",
                args: &["stays"],
                ..Case::plain("advice")
            })
        },
    ],
);
