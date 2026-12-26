use crate::facts::*;

pub const PROGRAM: Program = Program::ours(
    "by_turns",
    // `different_code_at_one_address` in `tests/images/closing.rs` asks for 100,000.
    &[Facts::of(Case {
        args: &["1000"],
        brings: &["by_turns_too"],
        ..Case::plain("by_turns")
    })],
);
