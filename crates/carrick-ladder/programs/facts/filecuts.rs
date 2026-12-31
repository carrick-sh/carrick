use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "filecuts",
    &[
        Facts {
            due: Due::With(Slice(6)),
            ..Facts::of(Case::plain("filecuts"))
        },
        Facts {
            due: Due::With(Slice(6)),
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
