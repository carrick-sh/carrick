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
    /// A process has ended, and its parent hears of that while the outputs are still open.
    AnEndLeavesFilesOpen => ["carrick-guest-linux calls::an_output_closes_with_its_last_descriptor"
        says "what the host hears"];
}
