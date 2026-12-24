//! What can go wrong in `door.rs`, and who notices.
carrick_wire::mistakes! {
    /// A program makes a call that we don't have, and nobody hears of that.
    UnknownCallNotCounted => ["carrick-ladder on_carrick::an_unknown_call_is_counted"
        says "unknown calls were counted"];
    /// A call that somebody has written is gone again. It's counted, but who looks?
    ACallGetsLost => ["carrick-ladder every_form_of_every_program::as_process_1" says "unwritten calls, and"];
    /// A program without `rseq` still gets to that call, and it alone. Every other call of a feature that is off is
    /// refused.
    RseqStaysReachable => [
        "carrick-ladder a_call_that_is_off_is_no_gap" says "all of them off",
        "carrick-ladder on_carrick::a_program_without_a_feature" says "gaps without everything"];
}
