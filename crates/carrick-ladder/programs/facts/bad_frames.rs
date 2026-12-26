use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "bad_frames",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        after: After::ends(
            &[exits(0), exits(1)],
            "it says how each child has ended, and goes on",
        ),
        otherwise_on_arm64: Some(
            "each CPU checks its own frame fields, reports its own SIGSEGV code on bad rt_sigreturn, and arm64 Linux 7.0 allows altstack underflow into writable pages below ss_sp",
        ),
        ..Facts::of(Case::plain("bad_frames"))
    }],
);
