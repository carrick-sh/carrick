use crate::facts::*;

pub const PROGRAM: Program = Program::ours(
    "stop_news",
    &[
        Facts {
            due: Due::With(Slice(5)),
            ..Facts::of(Case::plain("stop_news"))
        },
        Facts {
            due: Due::With(Slice(5)),
            otherwise_in_a_child: Some("only process 1 inherits orphans"),
            ..Facts::of(Case {
                name: "stop_news-orphans",
                args: &["orphans"],
                ..Case::plain("stop_news")
            })
        },
    ],
);
