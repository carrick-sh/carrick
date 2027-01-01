use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "task_limit",
    &[Facts {
        due: Due::Later {
            slice: Slice(6),
            until: Until::AProgramNeedsIt,
            why: "only a launch inside the kernel can set such a limit so far",
        },
        // Docker gives it no init of its own (`docker run --init`), or that would count too, and the first line would say no.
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
