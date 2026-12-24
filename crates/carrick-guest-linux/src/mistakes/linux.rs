//! What can go wrong in `linux.rs`, and who notices.
carrick_wire::mistakes! {
    /// The kernel hears which features are off, and gives the program all of them.
    TheSetGetsLost => [
        "carrick-ladder a_call_that_is_off_is_no_gap" says "all of them off",
        "carrick-ladder on_carrick::a_program_without_a_feature" says "gaps without everything"];
    /// Half of a program's 16 random bytes are always zero.
    HalfOfThemAreZero => ["carrick-ladder on_carrick::every_program_gets_random_bytes_of_its_own"
        says "in every program"];
    /// A fork gives its child every feature, also those that the parent hasn't got.
    AChildGetsEverything => ["carrick-ladder a_child_has_its_parents_features"
        says "a child's gaps"];
}
