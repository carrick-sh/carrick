use crate::facts::*;

const AFTER: Option<After> = After::ends(
    &[exits(0), exits(1)],
    "it says what each call has answered, and goes on",
);
const CONTAINER: Option<Container> = Some(Container::WithMounts(
    &[Mounted::new("/a", Mib(1))],
    "it lists a folder of a tree in memory that changes",
));
pub const PROGRAM: Program = Program::manual(
    "list_places",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(6)),
            container: CONTAINER,
            after: AFTER,
            ..Facts::of(Case::plain("list_places"))
        },
        Facts {
            due: Due::Later {
                slice: Slice(6),
                until: Until::AProgramNeedsIt,
                why: "a list on a tmpfs shows files twice if the one that comes next goes. Carrick shows each of them once, on purpose, as in \
                      `list_renamed-next`",
            },
            container: CONTAINER,
            after: AFTER,
            ..Facts::of(Case {
                name: "list_places-gone",
                args: &["gone"],
                ..Case::plain("list_places")
            })
        },
    ],
);
