use crate::facts::*;

pub const PROGRAM: Program = Program::ours(
    "forks",
    &[
        Facts::of(Case {
            args: &["1000"],
            ..Case::plain("forks")
        }),
        Facts::of(Case {
            name: "forks-read",
            args: &["20", "1", "read"],
            ..Case::plain("forks")
        }),
        Facts::of(Case {
            name: "forks-written",
            args: &["100", "1", "written"],
            ..Case::plain("forks")
        }),
        Facts::of(Case {
            name: "forks-written-beside",
            args: &["100", "1", "written-beside"],
            ..Case::plain("forks")
        }),
    ],
);
