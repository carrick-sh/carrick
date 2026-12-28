use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "proc_stat",
    &[
        Facts {
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each /proc/<pid>/stat call has answered, and goes on",
            ),
            ..Facts::of(Case::plain("proc_stat"))
        },
        Facts {
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each /proc/<pid>/task call has answered, and goes on",
            ),
            ..Facts::of(Case {
                name: "proc_stat-threads",
                args: &["threads"],
                ..Case::plain("proc_stat")
            })
        },
    ],
);
