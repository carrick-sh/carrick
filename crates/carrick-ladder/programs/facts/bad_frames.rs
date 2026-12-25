use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "bad_frames",
    &[Facts {
        due: Due::With(Slice(5)),
        otherwise_on_arm64: Some(
            "each CPU checks its own frame fields and reports its own SIGSEGV code on bad rt_sigreturn",
        ),
        ..Facts::of(Case::plain("bad_frames"))
    }],
);
