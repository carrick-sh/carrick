use crate::facts::*;

/// `tests/children.rs` has it do this far more often.
pub const PROGRAM: Program = Program::ours(
    "execve_crowd",
    &[Facts {
        due: Due::AlreadyIn(Slice(4)),
        after: After::ends(
            &[exits(1)],
            "it needs each of its hundred threads, and says so if there is one less",
        ),
        stumbles: Stumbles::AtNight(
            "a run of it makes a thousand threads, and some of them compute for whole slices",
        ),
        ..Facts::of(Case {
            args: &["10"],
            brings: &["execve_crowd"],
            ..Case::plain("execve_crowd")
        })
    }],
);
