use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "busy_program",
    &[
        Facts {
            due: Due::With(Slice(6)),
            container: Some(Container::WithMounts(
                &[Mounted::new("/a", Mib(1)).may_run()],
                "it starts programs from a tree in memory, and tries to write to them",
            )),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered, and goes on",
            ),
            ..Facts::of(Case::plain("busy_program"))
        },
        Facts {
            due: Due::With(Slice(6)),
            container: Some(Container::WithARootToWrite(
                "it starts programs from its root, and tries to write to them",
            )),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered, and goes on",
            ),
            ..Facts::of(Case {
                name: "busy_program-root",
                args: &["root"],
                ..Case::plain("busy_program")
            })
        },
    ],
);
