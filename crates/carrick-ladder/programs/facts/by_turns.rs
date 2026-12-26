use crate::facts::*;

pub const PROGRAM: Program = Program::ours(
    "by_turns",
    // `two_programs_with_other_code_take_turns` in `tests/images/closing.rs` asks for 100,000.
    &[Facts::of(Case {
        args: &["1000"],
        brings: &["by_turns_too"],
        ..Case::plain("by_turns")
    })],
);
