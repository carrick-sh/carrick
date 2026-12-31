use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "filecuts",
    &[
        Facts {
            due: Due::With(Slice(6)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered, and goes on",
            ),
            ..Facts::of(Case::plain("filecuts"))
        },
        Facts {
            due: Due::With(Slice(6)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered, and goes on",
            ),
            container: Some(Container::Never(
                "it fills all of `/dev/shm`. Docker's has 64 MiB, and without a container that would be half of the machine's memory",
            )),
            ..Facts::of(Case {
                name: "filecuts-full",
                args: &["full"],
                ..Case::plain("filecuts")
            })
        },
    ],
);
