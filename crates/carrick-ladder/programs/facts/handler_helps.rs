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
            "if a child dies before writing its answer, Caught::sleeps polls /proc/<child>/task/<child>/syscall for ever",
        ),
        stumbles: Stumbles::InParts(
            "with ~4,000 places it approaches the single-run limit on 1 CPU and leaves 2 CPUs untried; the night tries every part",
        ),
        ..Facts::of(Case::plain("handler_helps"))
    }],
);
