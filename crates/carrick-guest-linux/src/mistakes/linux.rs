//! What can go wrong in `linux.rs`, and who notices.
carrick_wire::mistakes! {
    /// The kernel hears which features are off, and gives the program all of them.
    TheSetGetsLost => [
        "carrick-ladder a_call_that_is_off_is_no_gap" says "all of them off",
        "carrick-ladder on_carrick::a_program_without_a_feature" says "gaps without everything"];
    /// A process has ended, and its parent hears of that while the outputs are still open.
    AnEndLeavesFilesOpen => ["carrick-guest-linux calls::an_output_closes_with_its_last_descriptor"
        says "what the host hears"];
}
