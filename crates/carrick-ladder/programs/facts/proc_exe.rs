use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "proc_exe",
    &[Facts {
        after: After::ends(
            &[exits(0), exits(1)],
            "it prints what each /proc/<pid>/exe call answered, and goes on",
        ),
        ..Facts::of(Case::plain("proc_exe"))
    }],
);
