use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "pipe_efault",
    &[Facts {
        after: After::ends(
            &[exits(0), exits(1), exits(2), exits(3), exits(4)],
            "it prints what ppoll, F_SETPIPE_SZ and write(4097) answer after an EFAULT write",
        ),
        ..Facts::of(Case::plain("pipe_efault"))
    }],
);
