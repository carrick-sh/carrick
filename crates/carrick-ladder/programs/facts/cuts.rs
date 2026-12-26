use crate::facts::*;

const fn part(name: &'static str, args: &'static [&'static str]) -> Facts {
    Facts {
        due: Due::AlreadyIn(Slice(5)),
        ..Facts::of(Case {
            name,
            args,
            ..Case::plain("cuts")
        })
    }
}
pub const PROGRAM: Program = Program::manual(
    "cuts",
    &[
        part("cuts", &[]),
        Facts {
            otherwise_on_arm64: Some("only x86-64 has `pause`"),
            ..part("cuts-pause", &["pause"])
        },
        part("cuts-never", &["never"]),
        part("cuts-masks", &["masks"]),
        part("cuts-news", &["news"]),
        Facts {
            otherwise_in_a_child: Some(
                "it says that it has to be process 1, and does nothing else",
            ),
            ..part("cuts-orphans", &["orphans"])
        },
    ],
);
