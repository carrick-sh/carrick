use crate::facts::*;

// Its other threads get two milliseconds to fall asleep in `read`, `write`, `wait4` and `nanosleep`. Nothing here shows whether they were
// asleep when the process ended: if they come later, the case says the same. `/proc/<pid>/task/<tid>/syscall` shows it, and carrick has
// that with slice 5.
pub const PROGRAM: Program = Program::manual(
    "exit_group",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            ..Facts::of(Case::plain("exit_group"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            ..Facts::of(Case {
                name: "exit_group-together",
                args: &["together"],
                ..Case::plain("exit_group")
            })
        },
    ],
);
