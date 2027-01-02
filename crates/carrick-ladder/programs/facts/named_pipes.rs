use crate::facts::*;

const AFTER: Option<After> = After::ends(
    &[exits(0), exits(1)],
    "it says what each call has answered, and goes on",
);
pub const PROGRAM: Program = Program::manual(
    "named_pipes",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(6)),
            container: Some(Container::WithMounts(
                &[Mounted::new("/a", Mib(1))],
                "it makes pipes with a name in a tree in memory",
            )),
            after: AFTER,
            ..Facts::of(Case::plain("named_pipes"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(6)),
            container: Some(Container::WithARootToWrite(
                "it makes pipes with a name in its root",
            )),
            after: AFTER,
            ..Facts::of(Case {
                name: "named_pipes-root",
                args: &["root"],
                ..Case::plain("named_pipes")
            })
        },
    ],
);
