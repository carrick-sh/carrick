use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "handler_helps",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        after: After::ends(
            &[exits(0), exits(1)],
            "without memory clone or pipe2 can fail and stop it with 1, or opening/reading /proc may be retried and it finishes with 0",
        ),
        may_never_end: Some(
            "if a child dies before writing its answer, Caught::sleeps polls /proc/<child>/task/<child>/syscall for ever (remove once Caught::sleeps checks is_there and records are renewed)",
        ),
        ..Facts::of(Case::plain("handler_helps"))
    }],
);
