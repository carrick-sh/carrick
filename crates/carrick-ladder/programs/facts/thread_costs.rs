use crate::facts::*;

const fn case(name: &'static str, args: &'static [&'static str]) -> Facts {
    Facts::of(Case {
        name,
        args,
        ..Case::plain("thread_costs")
    })
}
pub const PROGRAM: Program = Program::ours(
    "thread_costs",
    &[
        case("thread_costs-lock", &["lock 100"]),
        case("thread_costs-nobody", &["nobody 100"]),
        case("thread_costs-passes", &["passes 100"]),
        case("thread_costs-lives", &["lives 100"]),
        case("thread_costs-page", &["page 100 3"]),
        case("thread_costs-pages", &["pages 3 3"]),
        case("thread_costs-stack", &["stack 100"]),
        case("thread_costs-alone", &["alone 10"]),
    ],
);
