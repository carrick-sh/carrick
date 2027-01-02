use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "never_runs",
    &[Facts {
        due: Due::AlreadyIn(Slice(6)),
        container: Some(Container::WithMounts(
            &[
                Mounted::new("/a", Mib(1)),
                Mounted::new("/b", Mib(1)).may_run(),
            ],
            "it asks about one mount from which no program may run, and about another one",
        )),
        after: After::ends(
            &[exits(0), exits(1)],
            "it says what each call has answered, and goes on",
        ),
        ..Facts::of(Case::plain("never_runs"))
    }],
);
