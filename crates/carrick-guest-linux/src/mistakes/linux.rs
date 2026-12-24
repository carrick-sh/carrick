//! What can go wrong in `linux.rs`, and who notices.
carrick_wire::mistakes! {
    /// The kernel hears which features are off, and gives the program all of them.
    TheSetGetsLost => [
        "carrick-ladder a_call_that_is_off_is_no_gap" says "all of them off",
        "carrick-ladder on_carrick::a_program_without_a_feature" says "gaps without everything"];
    /// A program has a handler for a fault, it doesn't run, and nobody hears of that.
    AHandlerIsForgotten => ["carrick-ladder on_carrick::a_handler_that_doesnt_run_is_counted"
        says "handlers were counted"];
    /// Half of a program's 16 random bytes are always zero.
    HalfOfThemAreZero => ["carrick-ladder on_carrick::every_program_gets_random_bytes_of_its_own"
        says "in every program"];
    /// A fork gives its child every feature, also those that the parent hasn't got.
    AChildGetsEverything => ["carrick-ladder a_child_has_its_parents_features"
        says "a child's gaps"];
    /// A child does with each signal what a new program does.
    AChildForgetsTheActions => ["carrick-ladder a_child_starts_with_what_its_parent_said"
        says "carrick's answers to"];
    /// A child holds no signal back, and has no other stack, whatever its parent has said.
    AChildHoldsNothingBack => ["carrick-ladder a_child_starts_with_what_its_parent_said"
        says "carrick's answers to"];
    /// A program lowers a limit, and its child has the first one again.
    AChildHasTheFirstLimits => ["carrick-ladder a_child_starts_with_what_its_parent_said"
        says "carrick's answers to"];
    /// A process has ended, and its parent hears of that while the outputs are still open.
    AnEndLeavesFilesOpen => ["carrick-guest-linux calls::an_output_closes_with_its_last_descriptor"
        says "what the host hears"];
    /// A child gets the three descriptors of a new program, and not those of its parent.
    AChildStartsWithThree => ["carrick-ladder a_child_has_its_own_descriptors"
        says "how the parent ended"];
    /// A process has ended, and its parent hears of that before its files are closed.
    StatusBeforeTheFiles => ["carrick-ladder a_childs_output_closes_beside_its_parent"
        says "is still open for the host"];
    /// Its files are closed, but what that leaves behind waits until its parent has heard.
    ClosesAfterTheStatus => ["carrick-ladder a_childs_output_closes_beside_its_parent"
        says "is still open for the host"];
}
