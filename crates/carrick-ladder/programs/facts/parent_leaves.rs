use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "parent_leaves",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            ..Facts::of(Case::plain("parent_leaves"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            ..Facts::of(Case {
                name: "parent_leaves-threads",
                args: &["threads"],
                ..Case::plain("parent_leaves")
            })
        },
        // Its 0 can be luck, so it only records what Linux does. What proves the order is `a_thread_goes_after_its_childrens_signals`, the
        // model `a_number_goes_after_the_signals` and `a_leaving_threads_number_goes_for_all_at_once`: each is red without it
        // (`TheNumberGoesBeforeTheSignals`).
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            ..Facts::of(Case {
                name: "parent_leaves-number",
                args: &["number"],
                ..Case::plain("parent_leaves")
            })
        },
    ],
);
