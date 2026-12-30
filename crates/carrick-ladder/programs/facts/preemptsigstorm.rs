use crate::facts::*;

const RESTART_SYSCALL: Miss = Miss {
    name: "restart_syscall",
    call: both(219, 128),
    why: "restart_syscall: Linux makes it itself, after a signal in a sleep that nobody measures",
};

pub const PROGRAM: Program = Program::old(
    "std-slice5-signals2",
    "preemptsigstorm",
    &[Facts {
        // missing setitimer/alarm (5.8)
        due: Due::With(Slice(5)),
        after: After::ends(
            &[exits(0), exits(101), ABORTS],
            "without its child, threads or memory it panics or aborts, and else it prints what happened",
        ),
        may_miss: &[FUTEX, RESTART_SYSCALL],
        ..Facts::of(Case::plain("preemptsigstorm"))
    }],
);
