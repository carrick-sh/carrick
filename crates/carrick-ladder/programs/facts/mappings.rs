use crate::facts::*;

pub const PROGRAM: Program = Program::ours(
    "mappings",
    &[
        Facts {
            otherwise_on_arm64: Some(
                "the lowest address that a program may map is 65536 on x86-64 and 32768 on arm64: `mmap_min_addr` in proc_sys_vm(5), as Debian and Ubuntu build it",
            ),
            after: After::ends(
                &[exits(0), exits(1), faults(11)],
                "it says what each call has answered, and also writes to what `brk` should have given it",
            ),
            ..Facts::of(Case::plain("mappings"))
        },
        Facts {
            after: After::ends(
                &[exits(0), exits(1), faults(11)],
                "it says what each call has answered, and also writes to what `brk` should have given it",
            ),
            ..Facts::of(Case {
                name: "mappings-child",
                args: &["child"],
                ..Case::plain("mappings")
            })
        },
    ],
);
