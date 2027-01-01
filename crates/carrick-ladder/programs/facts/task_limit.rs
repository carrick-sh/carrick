use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "task_limit",
    &[Facts {
        due: Due::Later {
            slice: Slice(6),
            until: Until::AProgramNeedsIt,
            why: "a container of ours has no such limit yet",
        },
        container: Some(Container::WithAtMost(
            Tasks::new(20),
            "it makes threads and processes until there is no room",
        )),
        after: After::ends(
            &[exits(0), exits(1)],
            "whoever is refused a call says so and ends with 1",
        ),
        ..Facts::of(Case {
            args: &["20"],
            ..Case::plain("task_limit")
        })
    }],
);
