use crate::facts::*;

const PLACE: Option<Container> = Some(Container::WithMounts(
    &[Mounted::new("/a", Mib(1)).may_run()],
    "it starts programs from a tree in memory, and asks when they were read",
));
const AFTER: Option<After> = After::ends(
    &[exits(0), exits(1)],
    "it says what each call has answered, and goes on",
);

pub const PROGRAM: Program = Program::manual(
    "read_otherwise",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(6)),
            container: PLACE,
            after: AFTER,
            ..Facts::of(Case::plain("read_otherwise"))
        },
        Facts {
            due: Due::With(Slice(6)),
            container: PLACE,
            after: AFTER,
            ..Facts::of(Case {
                name: "read_otherwise-calls",
                args: &["calls"],
                ..Case::plain("read_otherwise")
            })
        },
        Facts {
            due: Due::Later {
                slice: Slice(6),
                until: Until::AProgramNeedsIt,
                why: "a file of memfd_create says with each read that it was read just now. Here it's as with relatime, so most reads take no lock",
            },
            after: AFTER,
            ..Facts::of(Case {
                name: "read_otherwise-memfd",
                args: &["memfd"],
                ..Case::plain("read_otherwise")
            })
        },
    ],
);
