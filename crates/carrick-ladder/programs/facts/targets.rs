use crate::facts::*;

pub const PROGRAM: Program = Program::ours(
    "targets",
    &[Facts {
        otherwise_in_a_child: Some("it says that it has to be process 1, and does nothing else"),
        after: After::ends(
            &[exits(0), exits(1)],
            "it says how each child has ended, and goes on",
        ),
        may_never_end: Some("process 1 waits until everybody is there, and the last one says so"),
        may_miss: &[PRCTL],
        stumbles: Stumbles::AtNight(
            "on 1 CPU its spinning children burn dozens of 3 ms slices (~0.6s/run), so stumbling all ~2000 places exceeds 960s",
        ),
        container: Some(Container::Never("it sends signals to everybody")),
        ..Facts::of(Case::plain("targets"))
    }],
);
