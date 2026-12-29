use crate::facts::*;

const MUNMAP: Miss = Miss {
    name: "munmap",
    call: both(11, 215),
    why: "munmap: the plain case never calls munmap (only the jit/jit-concurrent subcommands do); the calls seen are the C/standard library's own teardown",
};

pub const PROGRAM: Program = Program::old(
    "std-slice5-faults",
    "mprotectexec",
    &[Facts {
        due: Due::With(Slice(5)),
        after: After::ends(
            &[exits(0), exits(101), ABORTS],
            "without its children or memory it panics or aborts, and else it says what each child did",
        ),
        may_miss: &[MUNMAP],
        ..Facts::of(Case::plain("mprotectexec"))
    }],
);
